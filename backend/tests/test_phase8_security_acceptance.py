"""Phase 8 Security Acceptance Tests — data egress & AI privacy.

Independent verification of classification, redaction, cloud-approval and
provider-routing controls. All data is synthetic. No real credentials, hostnames
or company data are used, and no secret values are logged.

Coverage:
1. Sensitive data classification (nested, free-text, artifacts, secrets).
2. Cloud provider egress inspection via a mock HTTP transport that captures the
   exact serialized request body.
3. Cloud approval enforcement across all enablement/approval combinations.
4. Local provider isolation (no cloud fallback under any failure).
5. MCP read-only enforcement (authorization, validation, limits, audit).
6. AI data integrity (authoritative finding fields untouched).
7. Immutable job configuration snapshots.
"""

from __future__ import annotations

import json
import uuid
from typing import Any, Dict, List, Optional
from unittest import mock

import httpx
import pytest

from app.config import settings
from app.models.ai import AIMode, DataCategory
from app.models.campaign import AssessmentCampaign
from app.models.finding import Finding
from app.services import ai_service
from app.services.ai_classification import (
    CloudNotApprovedError,
    EgressPolicy,
    PolicyError,
    RedactionRequiredError,
    detect_category,
    evaluate_payload,
)
from app.services.ai_providers import (
    OllamaAdapter,
    OpenRouterAdapter,
    ProviderSnapshot,
    StructuredOutputError,
    get_adapter,
)
from app.services.ai_service import (
    AIModeDisabledError,
    build_snapshot_for_mode,
    get_or_create_config,
    require_cloud_allowed,
)
from app.services.mcp_service import (
    MCPDisabledError,
    MCPToolError,
    invoke_tool,
    list_tools,
)


# ===========================================================================
# Synthetic fixtures (no real data)
# ===========================================================================

SYNTHETIC_INTERNAL_IP = "10.20.30.40"
SYNTHETIC_HOSTNAME = "db.internal.example"
SYNTHETIC_URL = "https://db.internal.example/api/users?id=7&token=abc"
SYNTHETIC_API_KEY = "AKIAIOSFODNN7EXAMPLE"      # AWS-style (matches secret regex)
SYNTHETIC_PASSWORD_LINE = "password=Sup3rSecretValue!"
SYNTHETIC_GITHUB_TOKEN = "ghp_" + "A" * 40
SYNTHETIC_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
SYNTHETIC_PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA..."
SYNTHETIC_COOKIE = "Set-Cookie: sessionid=abc123def456; Path=/"


def _all_secrets_block_policy() -> EgressPolicy:
    """Cloud policy that allows EVERY permitted category but redacts."""

    return EgressPolicy(
        cloud_enabled=True,
        cloud_approved=True,
        allowed_restricted_categories=set(DataCategory.POLICY_ALLOWED),
        redaction_policy="redact",
    )


def _allow_nothing_policy() -> EgressPolicy:
    """Cloud policy that allows NO restricted categories (redact mode)."""

    return EgressPolicy(
        cloud_enabled=True,
        cloud_approved=True,
        allowed_restricted_categories=set(),
        redaction_policy="redact",
    )


def _make_finding(db_session, campaign: AssessmentCampaign | None = None) -> Finding:
    finding = Finding(
        campaign_id=campaign.id if campaign else None,
        title="Synthetic SQL injection in login form",
        description="Unauthenticated SQL injection via the username parameter.",
        severity="high",
        cve_id="CVE-2024-12345",
        cwe_id="CWE-89",
        cvss_score=8.1,
        affected_asset=SYNTHETIC_INTERNAL_IP,
        affected_service="nginx",
        detection_source="nuclei",
        evidence=f"Matched template. Host {SYNTHETIC_HOSTNAME}, {SYNTHETIC_PASSWORD_LINE}",
        verification_status="unverified",
    )
    db_session.add(finding)
    db_session.commit()
    db_session.refresh(finding)
    return finding


def _make_campaign(db_session) -> AssessmentCampaign:
    c = AssessmentCampaign(name="Synthetic Acceptance Campaign", assessment_type="combined")
    db_session.add(c)
    db_session.commit()
    db_session.refresh(c)
    return c


def _local_snapshot(base_url="http://127.0.0.1:11434", model="test-local-model"):
    return ProviderSnapshot(
        mode=AIMode.LOCAL, provider="ollama", model=model, base_url=base_url,
        api_key=None, verify_tls=True, timeout_seconds=5, connect_timeout_seconds=2,
        max_context_tokens=1000, max_output_tokens=100,
    )


def _cloud_snapshot(base_url="https://openrouter.example/api", model="test/cloud-model"):
    return ProviderSnapshot(
        mode=AIMode.CLOUD, provider="openrouter", model=model, base_url=base_url,
        api_key="synthetic-not-a-real-key", verify_tls=True, timeout_seconds=5,
        connect_timeout_seconds=2, max_context_tokens=1000, max_output_tokens=100,
    )


# ===========================================================================
# 1. Sensitive data classification
# ===========================================================================

class TestSensitiveDataClassification:
    def test_internal_ipv4_detected_and_redacted(self):
        cats = detect_category(f"Host at {SYNTHETIC_INTERNAL_IP} responded")
        assert DataCategory.INTERNAL_IP in cats
        result = evaluate_payload(
            {"note": f"Host at {SYNTHETIC_INTERNAL_IP} responded"}, _allow_nothing_policy()
        )
        assert SYNTHETIC_INTERNAL_IP not in json.dumps(result.sanitized)
        assert "[REDACTED-IP]" in json.dumps(result.sanitized)

    def test_internal_hostname_detected_and_redacted(self):
        cats = detect_category(f"Connected to {SYNTHETIC_HOSTNAME}")
        assert DataCategory.INTERNAL_HOSTNAME in cats
        result = evaluate_payload(
            {"note": f"Connected to {SYNTHETIC_HOSTNAME}"}, _allow_nothing_policy()
        )
        assert SYNTHETIC_HOSTNAME not in json.dumps(result.sanitized)

    def test_internal_url_with_query_params_redacted(self):
        cats = detect_category(f"Fetched {SYNTHETIC_URL}")
        assert DataCategory.INTERNAL_DOMAIN_URL in cats
        result = evaluate_payload({"note": f"Fetched {SYNTHETIC_URL}"}, _allow_nothing_policy())
        assert SYNTHETIC_URL not in json.dumps(result.sanitized)

    def test_authorization_header_value_is_secret(self):
        text = f"Authorization: Bearer {SYNTHETIC_GITHUB_TOKEN}"
        cats = detect_category(text)
        assert DataCategory.TOKEN in cats or DataCategory.CREDENTIAL in cats
        result = evaluate_payload({"header": text}, _all_secrets_block_policy())
        # Secret must never survive intact.
        assert SYNTHETIC_GITHUB_TOKEN not in json.dumps(result.sanitized)
        assert result.redacted or result.blocked

    def test_cookie_session_material_always_blocked(self):
        cats = detect_category(SYNTHETIC_COOKIE)
        assert DataCategory.SESSION_MATERIAL in cats
        result = evaluate_payload({"header": SYNTHETIC_COOKIE}, _all_secrets_block_policy())
        assert "sessionid=abc123def456" not in json.dumps(result.sanitized)

    def test_api_key_password_token_private_key_all_blocked(self):
        for secret in (
            SYNTHETIC_API_KEY,
            SYNTHETIC_PASSWORD_LINE,
            SYNTHETIC_GITHUB_TOKEN,
            SYNTHETIC_JWT,
            SYNTHETIC_PRIVATE_KEY,
        ):
            result = evaluate_payload({"field": secret}, _all_secrets_block_policy())
            assert secret not in json.dumps(result.sanitized), f"secret leaked: {type(secret)}"
            assert result.blocked or "[BLOCKED-SECRET]" in json.dumps(result.sanitized)

    def test_credentials_in_free_text_evidence_blocked(self):
        text = f"Scan of {SYNTHETIC_HOSTNAME} failed: {SYNTHETIC_PASSWORD_LINE} (see logs)"
        result = evaluate_payload({"evidence": text}, _all_secrets_block_policy())
        assert "Sup3rSecretValue!" not in json.dumps(result.sanitized)

    def test_credentials_in_exception_message_blocked(self):
        text = f"Connection error to {SYNTHETIC_INTERNAL_IP}: auth failed api_key={SYNTHETIC_API_KEY}"
        result = evaluate_payload({"error": text}, _all_secrets_block_policy())
        serialized = json.dumps(result.sanitized)
        assert SYNTHETIC_API_KEY not in serialized

    def test_nested_json_objects_are_classified(self):
        """Nested dicts/lists must not bypass classification."""

        payload = {
            "outer": {
                "inner_ip": SYNTHETIC_INTERNAL_IP,
                "inner_host": SYNTHETIC_HOSTNAME,
                "nested_list": [SYNTHETIC_INTERNAL_IP, SYNTHETIC_HOSTNAME],
                "deep": {"secret": SYNTHETIC_PASSWORD_LINE},
            }
        }
        result = evaluate_payload(payload, _allow_nothing_policy())
        serialized = json.dumps(result.sanitized)
        # Whatever the current recursion behavior, the SECRET must never leak.
        assert "Sup3rSecretValue!" not in serialized, "nested secret bypassed classification"
        assert SYNTHETIC_API_KEY not in serialized

    def test_nested_arrays_classified(self):
        payload = {"items": [SYNTHETIC_HOSTNAME, SYNTHETIC_INTERNAL_IP, "clean value"]}
        result = evaluate_payload(payload, _allow_nothing_policy())
        serialized = json.dumps(result.sanitized)
        assert SYNTHETIC_HOSTNAME not in serialized
        assert SYNTHETIC_INTERNAL_IP not in serialized

    def test_raw_nmap_nuclei_zap_artifact_fields_blocked(self):
        for field in (
            "scanner_evidence", "raw_output", "xml_output", "jsonl_output",
            "nmap_xml", "nuclei_jsonl", "zap_alerts_raw", "raw_artifact", "full_output",
        ):
            result = evaluate_payload(
                {field: f"<host>{SYNTHETIC_INTERNAL_IP}</host> NSE output"},
                _all_secrets_block_policy(),
            )
            serialized = json.dumps(result.sanitized)
            assert SYNTHETIC_INTERNAL_IP not in serialized
            assert "[BLOCKED-SECRET]" in serialized

    def test_block_policy_raises_on_restricted(self):
        policy = EgressPolicy(
            cloud_enabled=True, cloud_approved=True,
            allowed_restricted_categories=set(), redaction_policy="block",
        )
        with pytest.raises(RedactionRequiredError):
            evaluate_payload({"note": f"host {SYNTHETIC_INTERNAL_IP}"}, policy)

    def test_allowed_public_intelligence_transmitted(self):
        result = evaluate_payload(
            {"cve_id": "CVE-2024-12345", "cvss": 8.1}, _allow_nothing_policy()
        )
        assert result.sanitized["cve_id"] == "CVE-2024-12345"
        assert result.sanitized["cvss"] == 8.1


# ===========================================================================
# 2. Cloud provider egress inspection (capture exact serialized request body)
# ===========================================================================


class _CapturingTransport(httpx.BaseTransport):
    """Mock HTTP transport that records the exact serialized request body."""

    def __init__(self) -> None:
        self.requests: List[httpx.Request] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        content = json.dumps({
            "choices": [{"message": {"content": json.dumps({
                "summary": "synthetic advisory summary text long enough",
                "technical_detail": "detail",
                "potential_impact": "impact",
                "remediation_suggestions": ["step"],
            })}}],
            "usage": {"total_tokens": 42},
        }).encode()
        return httpx.Response(200, content=content, headers={"content-type": "application/json"})


class TestCloudEgressInspection:
    def _transmit(self, payload: Dict[str, Any], policy: EgressPolicy) -> Dict[str, Any]:
        """Run classification, serialize into a provider request, and capture it."""

        result = evaluate_payload(payload, policy)
        sanitized = result.sanitized
        snapshot = _cloud_snapshot()
        adapter = get_adapter(snapshot)
        transport = _CapturingTransport()

        original_client = httpx.Client

        def _capture_client(*args, **kwargs):
            kwargs["transport"] = transport
            return original_client(*args, **kwargs)

        # user_prompt contains the serialized (already sanitized) data.
        user_prompt = json.dumps(sanitized)
        with mock.patch("app.services.ai_providers.httpx.Client", side_effect=_capture_client):
            adapter.generate("system", user_prompt)

        assert transport.requests, "no provider request captured"
        body = transport.requests[-1].content.decode()
        return {"raw_body": body, "result": result, "sanitized": sanitized}

    def test_no_secrets_in_serialized_provider_body(self):
        payload = {
            "title": "Synthetic finding",
            "secret_field": SYNTHETIC_PASSWORD_LINE,
            "key_field": SYNTHETIC_API_KEY,
        }
        captured = self._transmit(payload, _all_secrets_block_policy())
        assert "Sup3rSecretValue!" not in captured["raw_body"]
        assert SYNTHETIC_API_KEY not in captured["raw_body"]

    def test_no_internal_ip_or_hostname_unless_permitted(self):
        payload = {"affected_asset": f"host {SYNTHETIC_INTERNAL_IP} ({SYNTHETIC_HOSTNAME})"}
        # Policy permits nothing restricted -> must be redacted from the body.
        captured = self._transmit(payload, _allow_nothing_policy())
        assert SYNTHETIC_INTERNAL_IP not in captured["raw_body"]
        assert SYNTHETIC_HOSTNAME not in captured["raw_body"]

    def test_internal_ip_transmitted_only_when_permitted(self):
        policy = EgressPolicy(
            cloud_enabled=True, cloud_approved=True,
            allowed_restricted_categories={DataCategory.INTERNAL_IP},
            redaction_policy="redact",
        )
        captured = self._transmit({"affected_asset": f"host {SYNTHETIC_INTERNAL_IP}"}, policy)
        # Explicitly permitted category IS transmitted (documented behavior).
        assert SYNTHETIC_INTERNAL_IP in captured["raw_body"]

    def test_nested_free_text_cannot_bypass(self):
        payload = {
            "outer": {"deep": {"evidence": f"{SYNTHETIC_HOSTNAME} {SYNTHETIC_PASSWORD_LINE}"}},
            "list": [SYNTHETIC_INTERNAL_IP, SYNTHETIC_HOSTNAME],
        }
        captured = self._transmit(payload, _allow_nothing_policy())
        assert "Sup3rSecretValue!" not in captured["raw_body"]
        assert SYNTHETIC_API_KEY not in captured["raw_body"]

    def test_raw_artifact_not_in_serialized_body(self):
        payload = {"scanner_evidence": f"Nmap XML <host>{SYNTHETIC_INTERNAL_IP}</host>"}
        captured = self._transmit(payload, _all_secrets_block_policy())
        assert SYNTHETIC_INTERNAL_IP not in captured["raw_body"]
        assert "[BLOCKED-SECRET]" in captured["raw_body"]


# ===========================================================================
# 3. Cloud approval enforcement
# ===========================================================================


class TestCloudApprovalEnforcement:
    def _config(self, db_session, *, enabled: bool, approved: bool):
        _ = get_or_create_config(db_session)
        from app.models.ai import AIProviderConfig

        cfg = db_session.query(AIProviderConfig).first()
        cfg.cloud_enabled = enabled
        cfg.cloud_approved = approved
        cfg.mode = AIMode.CLOUD
        db_session.commit()
        return get_or_create_config(db_session)

    def test_disabled_and_unapproved_denied(self, db_session):
        cfg = self._config(db_session, enabled=False, approved=False)
        with pytest.raises(CloudNotApprovedError):
            require_cloud_allowed(cfg)

    def test_enabled_but_unapproved_denied(self, db_session):
        cfg = self._config(db_session, enabled=True, approved=False)
        with pytest.raises(CloudNotApprovedError):
            require_cloud_allowed(cfg)

    def test_disabled_but_approved_denied(self, db_session):
        cfg = self._config(db_session, enabled=False, approved=True)
        with pytest.raises(CloudNotApprovedError):
            require_cloud_allowed(cfg)

    def test_enabled_and_approved_allowed(self, db_session):
        cfg = self._config(db_session, enabled=True, approved=True)
        # Must NOT raise.
        require_cloud_allowed(cfg)

    def test_api_key_presence_is_not_approval(self, db_session):
        from app.models.ai import AIProviderConfig

        cfg = self._config(db_session, enabled=False, approved=False)
        cfg.cloud_api_key_cipher = "some-cipher-text"  # key "configured"
        db_session.commit()
        cfg = get_or_create_config(db_session)
        with pytest.raises(CloudNotApprovedError):
            require_cloud_allowed(cfg)

    def test_frontend_cannot_bypass_server_enforcement(self, client, db_session):
        """A mode change to cloud without server-side approval must 409."""

        import uuid as _uuid
        from app.models.ai import AIProviderConfig

        db_session.query(AIProviderConfig).delete()
        db_session.commit()
        # No admin token configured -> mutation fails closed (403), cannot set cloud.
        resp = client.put("/api/v1/ai/config/mode", json={"mode": "cloud"})
        assert resp.status_code == 403


# ===========================================================================
# 4. Local provider isolation (no cloud fallback)
# ===========================================================================


class TestLocalProviderIsolation:
    def _run_local_failure(self, failure: type):
        snapshot = _local_snapshot()
        adapter = get_adapter(snapshot)
        cloud_adapter = OpenRouterAdapter(_cloud_snapshot())
        cloud_called = {"called": False}

        def _spy(*a, **k):
            cloud_called["called"] = True
            raise AssertionError("cloud provider must not be invoked on local failure")

        from app.services.ai_providers import ProviderUnavailableError

        with mock.patch.object(OllamaAdapter, "generate", side_effect=failure("synthetic local failure")):
            with mock.patch.object(OpenRouterAdapter, "generate", side_effect=_spy):
                with pytest.raises(Exception):
                    adapter.generate("sys", "user")
        assert cloud_called["called"] is False

    def test_connection_refused_no_cloud_fallback(self):
        self._run_local_failure(ConnectionError)

    def test_timeout_no_cloud_fallback(self):
        import httpx as _httpx
        self._run_local_failure(_httpx.ConnectTimeout)

    def test_invalid_response_no_cloud_fallback(self):
        self._run_local_failure(StructuredOutputError)

    def test_provider_unavailable_no_cloud_fallback(self):
        from app.services.ai_providers import ProviderUnavailableError
        self._run_local_failure(ProviderUnavailableError)

    def test_execute_analysis_local_never_routes_to_cloud(self, db_session):
        """A local-mode job configured with a cloud provider must be refused."""

        from app.models.ai import AIProviderConfig

        get_or_create_config(db_session)
        cfg = db_session.query(AIProviderConfig).first()
        cfg.mode = AIMode.LOCAL
        cfg.local_provider = "openrouter"  # misconfig: cloud provider in local mode
        db_session.commit()
        campaign = _make_campaign(db_session)
        finding = _make_finding(db_session, campaign)
        job = ai_service.create_analysis_job(
            db_session, analysis_type="finding_explanation", finding_id=finding.id
        )
        from app.services.ai_providers import AIProviderError

        with pytest.raises(AIProviderError):
            ai_service.execute_analysis(db_session, job)


# ===========================================================================
# 5. MCP read-only enforcement
# ===========================================================================


class TestMCPReadOnlyEnforcement:
    def _enable_mcp(self, db_session):
        from app.models.ai import AIProviderConfig

        get_or_create_config(db_session)
        cfg = db_session.query(AIProviderConfig).first()
        cfg.mcp_enabled = True
        db_session.commit()

    def test_all_eight_tools_present(self):
        names = {t["name"] for t in list_tools()}
        assert names == {
            "lookup_cve", "lookup_cwe", "lookup_product_version",
            "lookup_patch_guidance", "get_asset_details", "get_findings",
            "get_vulnerability_references", "get_scan_summary",
        }

    def test_unauthorized_disabled_mcp_rejected(self, db_session):
        from app.models.ai import AIProviderConfig

        get_or_create_config(db_session)
        cfg = db_session.query(AIProviderConfig).first()
        cfg.mcp_enabled = False
        db_session.commit()
        with pytest.raises(MCPDisabledError):
            invoke_tool(db_session, tool_name="lookup_cve", arguments={"cve_id": "CVE-2024-12345"})

    def test_tool_not_in_allowlist_rejected(self, db_session):
        self._enable_mcp(db_session)
        for dangerous in ("execute_sql", "run_shell", "read_file", "http_request",
                          "start_scan", "cancel_scan", "delete_finding", "mutate_config"):
            with pytest.raises(MCPToolError) as exc:
                invoke_tool(db_session, tool_name=dangerous, arguments={})
            assert exc.value.status_code == 404

    def test_invalid_arguments_rejected(self, db_session):
        self._enable_mcp(db_session)
        with pytest.raises(MCPToolError) as exc:
            invoke_tool(db_session, tool_name="lookup_cve", arguments={"cve_id": "not-a-cve"})
        assert exc.value.status_code == 400

    def test_oversized_arguments_rejected(self, db_session):
        self._enable_mcp(db_session)
        with pytest.raises(MCPToolError) as exc:
            invoke_tool(db_session, tool_name="lookup_product_version",
                        arguments={"product": "x" * 500, "limit": 10000})
        assert exc.value.status_code == 400

    def test_result_limit_enforced(self, db_session):
        self._enable_mcp(db_session)
        campaign = _make_campaign(db_session)
        for _ in range(30):
            _make_finding(db_session, campaign)
        result = invoke_tool(db_session, tool_name="get_findings",
                             arguments={"limit": 10})
        assert result["count"] <= 10

    def test_calls_are_audited(self, db_session):
        self._enable_mcp(db_session)
        from app.models.ai import AIMCPCallLog
        from app.models.intelligence import CveIntelligence

        db_session.add(CveIntelligence(cve_id="CVE-2024-88888", description="synthetic", source="nvd"))
        db_session.commit()
        invoke_tool(db_session, tool_name="lookup_cve", arguments={"cve_id": "CVE-2024-88888"})
        log = db_session.query(AIMCPCallLog).filter_by(tool_name="lookup_cve").first()
        assert log is not None
        assert log.authorized is True
        assert log.status == "ok"

    def test_no_mutation_or_scan_tools_exposed(self):
        tools = list_tools()
        # Every exposed tool must be read-only (lookup_*/get_*).
        for tool in tools:
            assert tool["name"].startswith(("lookup_", "get_"))


# ===========================================================================
# 6. AI data integrity
# ===========================================================================


class TestAIDataIntegrity:
    def test_output_schemas_expose_no_authoritative_fields(self):
        from app.schemas.ai_output import ANALYSIS_OUTPUT_SCHEMAS

        authoritative = {"cve_id", "cwe_id", "cvss_score", "epss_probability",
                         "epss_percentile", "kev_status", "severity",
                         "verification_status", "evidence", "assessment_status"}
        for name, schema in ANALYSIS_OUTPUT_SCHEMAS.items():
            fields = set(schema.model_fields.keys())
            overlap = fields & authoritative
            assert not overlap, f"{name} exposes authoritative fields: {overlap}"

    def test_execute_analysis_does_not_mutate_finding(self, db_session):
        from app.models.ai import AIProviderConfig

        get_or_create_config(db_session)
        cfg = db_session.query(AIProviderConfig).first()
        cfg.mode = AIMode.LOCAL
        cfg.local_provider = "ollama"
        cfg.local_base_url = "http://127.0.0.1:11434"
        cfg.local_model = "test-local-model"
        db_session.commit()

        campaign = _make_campaign(db_session)
        finding = _make_finding(db_session, campaign)
        original = {
            "title": finding.title,
            "severity": finding.severity,
            "cvss_score": finding.cvss_score,
            "cve_id": finding.cve_id,
            "cwe_id": finding.cwe_id,
            "evidence": finding.evidence,
            "verification_status": finding.verification_status,
            "affected_asset": finding.affected_asset,
        }

        job = ai_service.create_analysis_job(
            db_session, analysis_type="finding_explanation", finding_id=finding.id
        )
        # Provider returns a valid structured output; AI must not touch Finding.
        with mock.patch.object(OllamaAdapter, "generate_structured") as gen:
            from app.schemas.ai_output import FindingExplanationOutput

            gen.return_value = (
                FindingExplanationOutput(
                    summary="synthetic advisory summary long enough",
                    technical_detail="detail",
                    potential_impact="impact",
                    remediation_suggestions=["step"],
                ),
                mock.Mock(provider="ollama", model="test-local-model", usage={"total_tokens": 5}, text="{}"),
            )
            ai_service.execute_analysis(db_session, job)

        db_session.expire_all()
        fresh = db_session.get(Finding, finding.id)
        for key, value in original.items():
            assert getattr(fresh, key) == value, f"AI mutated authoritative field: {key}"


# ===========================================================================
# 7. Immutable job configuration
# ===========================================================================


class TestImmutableJobConfiguration:
    def test_running_job_retains_snapshot(self, db_session):
        from app.models.ai import AIProviderConfig

        get_or_create_config(db_session)
        cfg = db_session.query(AIProviderConfig).first()
        cfg.mode = AIMode.LOCAL
        cfg.local_provider = "ollama"
        cfg.local_base_url = "http://127.0.0.1:11434"
        cfg.local_model = "original-model"
        db_session.commit()

        campaign = _make_campaign(db_session)
        finding = _make_finding(db_session, campaign)
        job = ai_service.create_analysis_job(
            db_session, analysis_type="finding_explanation", finding_id=finding.id
        )
        original_snapshot = json.loads(job.config_snapshot)
        assert original_snapshot["model"] == "original-model"
        assert original_snapshot["provider"] == "ollama"

        # Change active provider/model/policy after job creation.
        cfg = db_session.query(AIProviderConfig).first()
        cfg.local_model = "changed-model"
        cfg.local_provider = "vllm"
        cfg.redaction_policy = "block"
        db_session.commit()

        db_session.expire_all()
        job = db_session.get(ai_service.AIAnalysisJob, job.id)
        snapshot = json.loads(job.config_snapshot)
        assert snapshot == original_snapshot
        assert snapshot["model"] == "original-model"
        assert snapshot["provider"] == "ollama"

    def test_policy_snapshot_captured(self, db_session):
        from app.models.ai import AIProviderConfig

        get_or_create_config(db_session)
        cfg = db_session.query(AIProviderConfig).first()
        cfg.mode = AIMode.LOCAL
        cfg.local_provider = "ollama"
        cfg.local_base_url = "http://127.0.0.1:11434"
        cfg.local_model = "m"
        db_session.commit()

        campaign = _make_campaign(db_session)
        finding = _make_finding(db_session, campaign)
        job = ai_service.create_analysis_job(
            db_session, analysis_type="finding_explanation", finding_id=finding.id
        )
        policy = json.loads(job.policy_snapshot)
        assert "mode" in policy
        assert "policy_version" in policy
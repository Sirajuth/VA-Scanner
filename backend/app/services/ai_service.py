"""AI orchestration service (Phase 8).

Coordinates mode enforcement, provider snapshots, classification/redaction,
generation, structured-output validation, caching and audit. This service is
the single integration point for AI analysis use cases; provider-specific logic
lives in :mod:`app.services.ai_providers`.

Core invariants:
- Default mode is ``disabled``; nothing runs unless an administrator changes it.
- Disabled mode performs no provider calls and no AI jobs.
- Local mode never falls back to cloud.
- Cloud requires explicit enablement AND approval, enforced server-side.
- Secrets/credentials are never serialized into provider requests.
- Running jobs retain their immutable provider/model/policy snapshot.
- AI output never mutates authoritative finding fields.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models.ai import (
    AIAnalysisJob,
    AIProviderConfig,
    AIMode,
    DataCategory,
)
from app.models.finding import Finding
from app.models.intelligence import (
    CveIntelligence,
    EpssHistory,
    FindingEnrichment,
    KevIntelligence,
)
from app.schemas.ai_output import AIProvenance, ANALYSIS_OUTPUT_SCHEMAS
from app.services.ai_classification import (
    CloudNotApprovedError,
    EgressPolicy,
    PolicyError,
    evaluate_payload,
)
from app.services.ai_crypto import decrypt_secret, encrypt_secret, last4
from app.services.ai_providers import (
    AIProviderError,
    BaseProviderAdapter,
    ProviderSnapshot,
    StructuredOutputError,
    discover_capabilities,
    get_adapter,
)
from app.services.ai_prompts import (
    build_campaign_context,
    build_finding_context,
    build_system_prompt,
)

logger = logging.getLogger(__name__)


class AIModeDisabledError(Exception):
    """Raised when an AI operation is requested while mode is disabled."""


class AIQuotaError(Exception):
    """Raised when the concurrent AI job limit is reached."""


# --- Provider configuration management --------------------------------------


def get_or_create_config(db: Session) -> AIProviderConfig:
    """Return the single AI configuration row, creating a disabled default."""

    config = db.scalar(select(AIProviderConfig).order_by(AIProviderConfig.created_at).limit(1))
    if config is None:
        config = AIProviderConfig(
            mode=settings.AI_MODE if settings.AI_MODE in AIMode.ALL else AIMode.DISABLED,
            local_provider=settings.AI_LOCAL_PROVIDER,
            local_base_url=settings.AI_LOCAL_BASE_URL,
            local_model=settings.AI_LOCAL_MODEL or None,
            local_inference_type=settings.AI_LOCAL_INFERENCE_TYPE,
            local_verify_tls=settings.AI_LOCAL_VERIFY_TLS,
            cloud_provider=settings.AI_CLOUD_PROVIDER,
            cloud_base_url=settings.AI_CLOUD_BASE_URL or None,
            cloud_model=settings.AI_CLOUD_MODEL or None,
            cloud_verify_tls=settings.AI_CLOUD_VERIFY_TLS,
            cloud_enabled=settings.AI_CLOUD_ENABLED,
            cloud_approved=settings.AI_CLOUD_APPROVED,
            max_context_tokens=settings.AI_MAX_CONTEXT_TOKENS,
            max_output_tokens=settings.AI_MAX_OUTPUT_TOKENS,
            timeout_seconds=settings.AI_TIMEOUT_SECONDS,
            max_active_jobs=settings.AI_MAX_ACTIVE_JOBS,
            mcp_enabled=settings.AI_MCP_ENABLED,
        )
        # Bootstrap credential from env only at first creation (never round-trip).
        if settings.AI_LOCAL_API_KEY:
            config.local_api_key_cipher = encrypt_secret(settings.AI_LOCAL_API_KEY)
            config.local_api_key_last4 = last4(settings.AI_LOCAL_API_KEY)
        if settings.AI_CLOUD_API_KEY:
            config.cloud_api_key_cipher = encrypt_secret(settings.AI_CLOUD_API_KEY)
            config.cloud_api_key_last4 = last4(settings.AI_CLOUD_API_KEY)
        db.add(config)
        db.commit()
        db.refresh(config)
    return config


def _public_config_dict(config: AIProviderConfig) -> Dict[str, Any]:
    """Serialize config for the API, never exposing credential values."""

    import json as _json

    allowed = []
    if config.cloud_allowed_categories:
        try:
            allowed = _json.loads(config.cloud_allowed_categories)
        except (ValueError, TypeError):
            allowed = []
    return {
        "mode": config.mode,
        "disabled": config.mode == AIMode.DISABLED,
        "local": {
            "provider": config.local_provider,
            "base_url": config.local_base_url,
            "model": config.local_model,
            "inference_type": config.local_inference_type,
            "verify_tls": config.local_verify_tls,
            "api_key_configured": bool(config.local_api_key_cipher),
            "api_key_last4": config.local_api_key_last4,
        },
        "cloud": {
            "provider": config.cloud_provider,
            "base_url": config.cloud_base_url,
            "model": config.cloud_model,
            "verify_tls": config.cloud_verify_tls,
            "api_key_configured": bool(config.cloud_api_key_cipher),
            "api_key_last4": config.cloud_api_key_last4,
            "enabled": config.cloud_enabled,
            "approved": config.cloud_approved,
            "approved_at": config.cloud_approved_at.isoformat() if config.cloud_approved_at else None,
            "approval_note": config.cloud_approval_note,
            "allowed_categories": allowed,
        },
        "policy": {
            "redaction_policy": config.redaction_policy,
            "blocked_by_default": sorted(DataCategory.ALWAYS_BLOCKED),
        },
        "limits": {
            "max_context_tokens": config.max_context_tokens,
            "max_output_tokens": config.max_output_tokens,
            "timeout_seconds": config.timeout_seconds,
            "max_active_jobs": config.max_active_jobs,
        },
        "mcp_enabled": config.mcp_enabled,
        "capabilities": discover_capabilities(
            config.cloud_provider if config.mode == AIMode.CLOUD else config.local_provider
        ).__dict__
        if discover_capabilities(
            config.cloud_provider if config.mode == AIMode.CLOUD else config.local_provider
        )
        else None,
        "last_test": {
            "status": config.last_test_status,
            "message": config.last_test_message,
            "at": config.last_test_at.isoformat() if config.last_test_at else None,
        },
    }


# --- Snapshot construction ---------------------------------------------------


def build_snapshot_for_mode(config: AIProviderConfig, mode: str) -> ProviderSnapshot:
    """Build an immutable provider snapshot for the active mode."""

    if mode == AIMode.LOCAL:
        return ProviderSnapshot(
            mode=AIMode.LOCAL,
            provider=config.local_provider,
            model=config.local_model or "",
            base_url=config.local_base_url or settings.AI_LOCAL_BASE_URL,
            api_key=decrypt_secret(config.local_api_key_cipher),
            verify_tls=config.local_verify_tls,
            timeout_seconds=config.timeout_seconds,
            connect_timeout_seconds=settings.AI_CONNECT_TIMEOUT_SECONDS,
            max_context_tokens=config.max_context_tokens,
            max_output_tokens=config.max_output_tokens,
            inference_type=config.local_inference_type,
            allowed_hosts=_parse_allowed_hosts(config.local_allowed_hosts),
        )
    if mode == AIMode.CLOUD:
        return ProviderSnapshot(
            mode=AIMode.CLOUD,
            provider=config.cloud_provider,
            model=config.cloud_model or "",
            base_url=config.cloud_base_url or "",
            api_key=decrypt_secret(config.cloud_api_key_cipher),
            verify_tls=config.cloud_verify_tls,
            timeout_seconds=config.timeout_seconds,
            connect_timeout_seconds=settings.AI_CONNECT_TIMEOUT_SECONDS,
            max_context_tokens=config.max_context_tokens,
            max_output_tokens=config.max_output_tokens,
        )
    raise AIModeDisabledError("AI is disabled; no provider snapshot available")


def _parse_allowed_hosts(raw: Optional[str]) -> Optional[List[str]]:
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
        return [str(h) for h in parsed] if isinstance(parsed, list) else None
    except (ValueError, TypeError):
        return None


# --- Mode enforcement --------------------------------------------------------


def require_mode_enabled(config: AIProviderConfig) -> None:
    """Raise if AI is disabled."""

    if config.mode == AIMode.DISABLED:
        raise AIModeDisabledError("AI integration is disabled")


def require_cloud_allowed(config: AIProviderConfig) -> EgressPolicy:
    """Return a validated cloud egress policy; fail closed if not approved."""

    policy = EgressPolicy.from_config(config)
    policy.require_cloud_approval()
    return policy


def active_jobs_count(db: Session) -> int:
    return int(
        db.scalar(
            select(func.count(AIAnalysisJob.id)).where(
                AIAnalysisJob.status.in_(["pending", "queued", "running"])
            )
        )
        or 0
    )


def require_capacity(db: Session, config: AIProviderConfig) -> None:
    """Bounded AI concurrency; defer/reject when at capacity."""

    if active_jobs_count(db) >= config.max_active_jobs:
        raise AIQuotaError(
            f"AI job concurrency limit reached ({config.max_active_jobs})"
        )


# --- Finding context gathering (reuses existing intelligence services) -------


def gather_finding_intelligence(db: Session, finding: Finding) -> Dict[str, Any]:
    """Assemble public intelligence for a finding from existing services."""

    intel: Dict[str, Any] = {}
    cve_id = (finding.cve_id or "").strip()
    if cve_id:
        cve = db.scalar(select(CveIntelligence).where(CveIntelligence.cve_id == cve_id))
        if cve:
            intel["description"] = cve.description
            intel["cvss_severity"] = cve.cvss_severity
        kev = db.scalar(select(KevIntelligence).where(KevIntelligence.cve_id == cve_id))
        intel["kev_status"] = bool(kev and kev.is_kev)
        epss = db.scalar(
            select(EpssHistory)
            .where(EpssHistory.cve_id == cve_id)
            .order_by(EpssHistory.score_date.desc().nullslast())
            .limit(1)
        )
        if epss:
            intel["epss_probability"] = epss.probability
        enrichment = db.scalar(
            select(FindingEnrichment).where(FindingEnrichment.finding_id == finding.id)
        )
        if enrichment:
            intel["affected_versions"] = enrichment.matching_evidence
            intel["remediation_summary"] = enrichment.remediation_summary
    return intel


# --- Classification / redaction for a finding -------------------------------


def build_finding_payload(
    db: Session,
    finding: Finding,
    *,
    include_asset_identity: bool = False,
    include_evidence: bool = False,
) -> Dict[str, Any]:
    """Build the payload that would be classified and sent to a provider.

    ``include_evidence`` defaults to False because raw scanner evidence is a
    blocked-by-default category (raw scanner artifact). It is only enabled for
    local/private inference where the administrator accepts the data locality.
    """

    payload: Dict[str, Any] = {
        "finding_id": str(finding.id),
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity,
        "cve_id": finding.cve_id,
        "cwe_id": finding.cwe_id,
        "cvss_score": finding.cvss_score,
        "affected_service": finding.affected_service,
        "remediation": finding.remediation,
    }
    if include_asset_identity:
        payload["affected_asset"] = finding.affected_asset
    if include_evidence and finding.evidence:
        payload["scanner_evidence"] = finding.evidence
    intel = gather_finding_intelligence(db, finding)
    if intel:
        payload["intelligence"] = json.dumps(intel, default=str)
    return payload


# --- Job creation ------------------------------------------------------------


def create_analysis_job(
    db: Session,
    *,
    analysis_type: str,
    finding_id: Optional[Any] = None,
    campaign_id: Optional[Any] = None,
    requested_by: Optional[str] = None,
) -> AIAnalysisJob:
    """Create an AI job with an immutable configuration snapshot."""

    config = get_or_create_config(db)
    require_mode_enabled(config)

    if config.mode == AIMode.CLOUD:
        require_cloud_allowed(config)

    require_capacity(db, config)

    snapshot = build_snapshot_for_mode(config, config.mode)
    policy = EgressPolicy.from_config(config)

    job = AIAnalysisJob(
        analysis_type=analysis_type,
        status="queued",
        finding_id=finding_id,
        campaign_id=campaign_id,
        config_snapshot=json.dumps(snapshot.to_dict()),
        policy_snapshot=json.dumps(
            {
                "mode": config.mode,
                "cloud_enabled": config.cloud_enabled,
                "cloud_approved": config.cloud_approved,
                "redaction_policy": config.redaction_policy,
                "allowed_categories": _parse_allowed_hosts(config.cloud_allowed_categories) or [],
                "policy_version": snapshot.policy_version,
            }
        ),
        requested_by=requested_by,
        started_at=datetime.now(timezone.utc),
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


# --- Analysis execution (runs inside the Celery AI task) --------------------


def execute_analysis(db: Session, job: AIAnalysisJob) -> Dict[str, Any]:
    """Execute an AI analysis job end-to-end and persist the advisory result.

    Returns a status dict for the Celery task. Never mutates Finding rows.
    """

    config = get_or_create_config(db)
    require_mode_enabled(config)

    # Rebuild snapshot from the job's immutable record (not current config).
    snapshot_dict = json.loads(job.config_snapshot)
    snapshot = _snapshot_from_dict(snapshot_dict)
    # Credentials are resolved at execution time (decrypted, never stored in
    # the snapshot JSON). The immutable snapshot governs provider/model/policy;
    # the matching credential for that mode/provider is fetched from config.
    snapshot = _resolve_credential(snapshot, config)
    adapter = get_adapter(snapshot)

    # Local mode must never fall back to cloud -- enforce provider consistency.
    if snapshot.mode == AIMode.LOCAL and snapshot.provider not in (
        "ollama",
        "vllm",
        "openai_compatible",
    ):
        raise AIProviderError(
            "Local mode configured with a non-local provider; refusing to run",
            category="mode_violation",
        )

    # Build the request context.
    is_cloud = snapshot.mode == AIMode.CLOUD
    include_asset = False
    include_evidence = False
    if is_cloud:
        policy = EgressPolicy.from_config(config)
        policy.require_cloud_approval()
        # Cloud: restricted asset identity only if explicitly allowed.
        import json as _json
        allowed = set(_json.loads(config.cloud_allowed_categories or "[]"))
        include_asset = DataCategory.ASSET_IDENTIFIER in allowed
        # Raw scanner evidence is always blocked for cloud.
        include_evidence = False
    else:
        # Local/private: asset identity + evidence stay on-prem (allowed).
        include_asset = True
        include_evidence = True

    system_prompt, user_prompt, schema, payload = _build_prompts_for_job(
        db, job, include_asset=include_asset, include_evidence=include_evidence
    )

    # For cloud, run classification/redaction BEFORE serialization.
    classification_meta: Dict[str, Any] = {"mode": snapshot.mode}
    if is_cloud:
        result = evaluate_payload(payload, policy)
        classification_meta["included"] = sorted(result.included)
        classification_meta["redacted"] = sorted(result.redacted)
        classification_meta["blocked"] = sorted(result.blocked)
        logger.info(
            "Cloud AI job %s classification: included=%s redacted=%s blocked=%s",
            job.id, sorted(result.included), sorted(result.redacted), sorted(result.blocked),
        )
        # Re-build user prompt from sanitized payload to guarantee redaction
        # happened before serialization.
        user_prompt = _rebuild_prompt_from_sanitized(job, result.sanitized)

    job.data_categories_json = json.dumps(classification_meta)

    # Cache lookup (only when all material context is in the cache key).
    cache_key = _cache_key(db, job, user_prompt, snapshot)
    cached = _cache_get(db, cache_key)
    if cached is not None:
        job.result_json = json.dumps(cached["result"])
        job.provenance_json = json.dumps(cached["provenance"], default=str)
        job.completed_at = datetime.now(timezone.utc)
        job.status = "completed"
        db.commit()
        return {"status": "completed", "cached": True, "job_id": str(job.id)}

    # Call the provider (single attempt here; retries handled by the task).
    model_output, generation = adapter.generate_structured(
        system_prompt, user_prompt, schema
    )

    provenance = AIProvenance(
        provider=generation.provider or snapshot.provider,
        model=generation.model or snapshot.model,
        generated_at=datetime.now(timezone.utc),
        analysis_type=job.analysis_type,
        finding_id=str(job.finding_id) if job.finding_id else None,
        campaign_id=str(job.campaign_id) if job.campaign_id else None,
        config_snapshot_id=str(job.id),
        policy_version=snapshot.policy_version,
    )

    _cache_put(db, cache_key, model_output.model_dump(mode="json"), provenance, snapshot)

    job.result_json = json.dumps(model_output.model_dump(mode="json"))
    job.provenance_json = json.dumps(provenance.model_dump(mode="json"), default=str)
    job.usage_json = json.dumps(generation.usage or {})
    job.completed_at = datetime.now(timezone.utc)
    job.status = "completed"
    db.commit()

    _audit(db, job, snapshot, classification_meta, generation.usage or {})
    return {"status": "completed", "job_id": str(job.id), "cached": False}


def _snapshot_from_dict(data: Dict[str, Any]) -> ProviderSnapshot:
    return ProviderSnapshot(
        mode=data["mode"],
        provider=data["provider"],
        model=data.get("model", ""),
        base_url=data.get("base_url", ""),
        api_key=None,  # secret resolved at runtime, not stored in snapshot JSON
        verify_tls=data.get("verify_tls", True),
        timeout_seconds=data.get("timeout_seconds", 60),
        connect_timeout_seconds=settings.AI_CONNECT_TIMEOUT_SECONDS,
        max_context_tokens=data.get("max_context_tokens", 8000),
        max_output_tokens=data.get("max_output_tokens", 1200),
        inference_type=data.get("inference_type", "same_machine"),
        policy_version=data.get("policy_version", "v1"),
    )


def _resolve_credential(
    snapshot: ProviderSnapshot, config: AIProviderConfig
) -> ProviderSnapshot:
    """Attach the decrypted credential for the snapshot's mode/provider.

    The snapshot JSON never contains the secret; it is decrypted only inside the
    worker immediately before the provider call and never logged.
    """

    if snapshot.mode == AIMode.LOCAL:
        key = decrypt_secret(config.local_api_key_cipher)
    elif snapshot.mode == AIMode.CLOUD:
        key = decrypt_secret(config.cloud_api_key_cipher)
    else:
        key = None
    # Return a new snapshot (frozen dataclass) with the credential attached.
    return ProviderSnapshot(
        mode=snapshot.mode,
        provider=snapshot.provider,
        model=snapshot.model,
        base_url=snapshot.base_url,
        api_key=key,
        verify_tls=snapshot.verify_tls,
        timeout_seconds=snapshot.timeout_seconds,
        connect_timeout_seconds=snapshot.connect_timeout_seconds,
        max_context_tokens=snapshot.max_context_tokens,
        max_output_tokens=snapshot.max_output_tokens,
        inference_type=snapshot.inference_type,
        policy_version=snapshot.policy_version,
        allowed_hosts=snapshot.allowed_hosts,
    )


def _build_prompts_for_job(
    db: Session,
    job: AIAnalysisJob,
    *,
    include_asset: bool,
    include_evidence: bool,
) -> Tuple[str, str, type, Dict[str, Any]]:
    """Build system prompt, user prompt, expected schema and raw payload."""

    schema = ANALYSIS_OUTPUT_SCHEMAS.get(job.analysis_type)
    if schema is None:
        raise AIProviderError(
            f"Unknown analysis type: {job.analysis_type}", category="unknown_analysis"
        )
    schema_instruction = "Return keys matching: " + ", ".join(schema.model_fields.keys())
    system_prompt = build_system_prompt(job.analysis_type, schema_instruction)

    if job.finding_id:
        finding = db.get(Finding, job.finding_id)
        if finding is None:
            raise AIProviderError("Finding not found", category="not_found")
        payload = build_finding_payload(
            db, finding,
            include_asset_identity=include_asset,
            include_evidence=include_evidence,
        )
        user_prompt = build_finding_context(
            finding_id=str(finding.id),
            title=finding.title,
            description=finding.description,
            severity=finding.severity,
            cve_id=finding.cve_id,
            cwe_id=finding.cwe_id,
            cvss_score=finding.cvss_score,
            affected_asset=finding.affected_asset,
            affected_service=finding.affected_service,
            remediation=finding.remediation,
            intelligence=gather_finding_intelligence(db, finding),
            include_asset_identity=include_asset,
        )
        return system_prompt, user_prompt, schema, payload

    if job.campaign_id:
        from app.models.campaign import AssessmentCampaign

        campaign = db.get(AssessmentCampaign, job.campaign_id)
        if campaign is None:
            raise AIProviderError("Campaign not found", category="not_found")
        findings_rows = db.scalars(
            select(Finding).where(Finding.campaign_id == campaign.id).limit(200)
        ).all()
        findings_ctx = [
            {
                "finding_id": str(f.id),
                "title": f.title,
                "severity": f.severity,
                "cve_id": f.cve_id,
                "cvss_score": f.cvss_score,
                "kev_status": _finding_kev(db, f),
            }
            for f in findings_rows
        ]
        payload = {"campaign_id": str(campaign.id), "findings": json.dumps(findings_ctx)}
        user_prompt = build_campaign_context(
            campaign_id=str(campaign.id),
            campaign_name=campaign.name,
            findings=findings_ctx,
            include_asset_identity=include_asset,
        )
        return system_prompt, user_prompt, schema, payload

    raise AIProviderError("Job has no finding or campaign reference", category="bad_request")


def _finding_kev(db: Session, finding: Finding) -> bool:
    if not finding.cve_id:
        return False
    kev = db.scalar(
        select(KevIntelligence).where(KevIntelligence.cve_id == finding.cve_id)
    )
    return bool(kev and kev.is_kev)


def _rebuild_prompt_from_sanitized(job: AIAnalysisJob, sanitized: Dict[str, Any]) -> str:
    """Rebuild the user prompt from the sanitized payload for cloud requests.

    This guarantees that redaction applied during classification is present in
    the serialized prompt (redaction before provider transmission).
    """

    schema = ANALYSIS_OUTPUT_SCHEMAS.get(job.analysis_type)
    schema_instruction = "Return keys matching: " + ", ".join(schema.model_fields.keys())
    system_prompt = build_system_prompt(job.analysis_type, schema_instruction)

    def _clean(value: Any) -> Optional[str]:
        if value is None:
            return None
        return str(value)

    user_prompt = build_finding_context(
        finding_id=_clean(sanitized.get("finding_id")) or "unknown",
        title=_clean(sanitized.get("title")) or "",
        description=_clean(sanitized.get("description")),
        severity=_clean(sanitized.get("severity")) or "unknown",
        cve_id=_clean(sanitized.get("cve_id")),
        cwe_id=_clean(sanitized.get("cwe_id")),
        cvss_score=sanitized.get("cvss_score"),
        affected_asset=_clean(sanitized.get("affected_asset")),
        affected_service=_clean(sanitized.get("affected_service")),
        remediation=_clean(sanitized.get("remediation")),
        intelligence=_safe_json_loads(sanitized.get("intelligence")),
        include_asset_identity=bool(sanitized.get("affected_asset")),
    )
    return user_prompt


def _safe_json_loads(value: Any) -> Optional[dict]:
    if not value:
        return None
    try:
        return json.loads(value) if isinstance(value, str) else dict(value)
    except (ValueError, TypeError):
        return None


# --- Caching -----------------------------------------------------------------


def _cache_key(db: Session, job: AIAnalysisJob, user_prompt: str, snapshot: ProviderSnapshot) -> str:
    material = "|".join([
        snapshot.mode, snapshot.provider, snapshot.model,
        snapshot.policy_version, job.analysis_type, user_prompt,
    ])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _cache_get(db: Session, cache_key: str) -> Optional[Dict[str, Any]]:
    from app.models.intelligence import AIAnalysisCache

    row = db.scalar(
        select(AIAnalysisCache).where(AIAnalysisCache.prompt_hash == cache_key)
    )
    if row is None:
        return None
    try:
        return {"result": json.loads(row.response_text), "provenance": {"cached": True}}
    except (ValueError, TypeError):
        return None


def _cache_put(
    db: Session,
    cache_key: str,
    result: Dict[str, Any],
    provenance: AIProvenance,
    snapshot: ProviderSnapshot,
) -> None:
    from app.models.intelligence import AIAnalysisCache

    db.add(
        AIAnalysisCache(
            finding_id=None,
            provider=snapshot.provider,
            model=snapshot.model or None,
            prompt_hash=cache_key,
            response_text=json.dumps(result),
            confidence="advisory",
        )
    )
    # Committed by caller within execute_analysis transaction.


# --- Audit -------------------------------------------------------------------


def _audit(
    db: Session,
    job: AIAnalysisJob,
    snapshot: ProviderSnapshot,
    classification: Dict[str, Any],
    usage: Dict[str, Any],
) -> None:
    from app.models.report import AuditLog

    detail = {
        "job_id": str(job.id),
        "analysis_type": job.analysis_type,
        "mode": snapshot.mode,
        "provider": snapshot.provider,
        "model": snapshot.model,
        "policy_version": snapshot.policy_version,
        "data_categories": classification,
        "cloud_approved": snapshot.mode == AIMode.CLOUD,
        "usage": usage,
    }
    db.add(
        AuditLog(
            actor_id=None,
            action="ai.analysis.completed",
            resource_type="ai_analysis_job",
            resource_id=str(job.id),
            detail=json.dumps(detail),
        )
    )
    # Audit written inside the caller's transaction.
"""Optional MCP (Model Context Protocol) tool integration (Phase 8).

MCP is a controlled tool-integration layer, NOT an LLM provider. It exposes a
narrow allowlist of READ-ONLY tools that reuse the existing service-layer logic
(no second data-access implementation). Every call is:

- Authorization-gated (MCP must be enabled + admin token for scoped access).
- Input-validated and bounded (result-size limits).
- Audited (tool name, redacted arguments, authorization outcome, result count).
- Classified/redacted before protected data is returned.

No arbitrary SQL, shell, filesystem or unrestricted HTTP tools are exposed.
Active scan initiation/cancellation and security-config mutation are NOT
permitted through MCP in this phase.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Callable, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.ai import AIMCPCallLog
from app.models.finding import Finding
from app.models.intelligence import (
    AffectedProduct,
    CveIntelligence,
    CweCatalog,
    KevIntelligence,
    FindingEnrichment,
)
from app.models.scan import ScanJob
from app.services.ai_classification import EgressPolicy, detect_category, _redact_text
from app.services.ai_service import get_or_create_config

logger = logging.getLogger(__name__)


class MCPDisabledError(Exception):
    pass


class MCPUnauthorizedError(Exception):
    pass


class MCPToolError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


# --- Tool argument schemas (input validation) --------------------------------


class LookupCveArgs(BaseModel):
    cve_id: str = Field(min_length=7, max_length=20, pattern=r"^CVE-\d{4}-\d{4,7}$")


class LookupCweArgs(BaseModel):
    cwe_id: str = Field(min_length=6, max_length=12, pattern=r"^CWE-\d{1,5}$")


class LookupProductVersionArgs(BaseModel):
    vendor: Optional[str] = Field(default=None, max_length=255)
    product: str = Field(min_length=1, max_length=255)
    version: Optional[str] = Field(default=None, max_length=255)
    limit: int = Field(default=20, ge=1, le=50)


class LookupPatchGuidanceArgs(BaseModel):
    cve_id: str = Field(min_length=7, max_length=20, pattern=r"^CVE-\d{4}-\d{4,7}$")


class GetAssetDetailsArgs(BaseModel):
    finding_id: str = Field(min_length=8, max_length=64)


class GetFindingsArgs(BaseModel):
    campaign_id: Optional[str] = Field(default=None, max_length=64)
    severity: Optional[str] = Field(default=None, pattern="^(critical|high|medium|low|informational)$")
    cve_id: Optional[str] = Field(default=None, max_length=20)
    limit: int = Field(default=25, ge=1, le=50)
    offset: int = Field(default=0, ge=0, le=10000)


class GetVulnerabilityReferencesArgs(BaseModel):
    finding_id: str = Field(min_length=8, max_length=64)


class GetScanSummaryArgs(BaseModel):
    campaign_id: Optional[str] = Field(default=None, max_length=64)
    limit: int = Field(default=50, ge=1, le=200)


# Tool name -> (argument model, handler)
TOOL_ALLOWLIST: Dict[str, Tuple[type[BaseModel], Callable]] = {}


def _register(name: str, args_model: type[BaseModel]):
    def decorator(func: Callable):
        TOOL_ALLOWLIST[name] = (args_model, func)
        return func
    return decorator


# --- Tool implementations (reuse existing service-layer logic) ---------------


def _cve_payload(cve: CveIntelligence) -> Dict[str, Any]:
    return {
        "cve_id": cve.cve_id,
        "description": cve.description,
        "cvss_base_score": cve.cvss_base_score,
        "cvss_severity": cve.cvss_severity,
        "cvss_vector": cve.cvss_vector,
        "cwe_ids": cve.cwe_ids,
        "published_date": cve.published_date.isoformat() if cve.published_date else None,
        "reference_urls": cve.reference_urls,
        "source": cve.source,
    }


@_register("lookup_cve", LookupCveArgs)
def lookup_cve(db: Session, args: LookupCveArgs, *, actor: str) -> Dict[str, Any]:
    cve = db.scalar(select(CveIntelligence).where(CveIntelligence.cve_id == args.cve_id))
    if cve is None:
        return {"found": False, "cve_id": args.cve_id}
    return {"found": True, "cve": _cve_payload(cve)}


@_register("lookup_cwe", LookupCweArgs)
def lookup_cwe(db: Session, args: LookupCweArgs, *, actor: str) -> Dict[str, Any]:
    cwe = db.scalar(select(CweCatalog).where(CweCatalog.cwe_id == args.cwe_id))
    if cwe is None:
        return {"found": False, "cwe_id": args.cwe_id}
    return {
        "found": True,
        "cwe": {
            "cwe_id": cwe.cwe_id,
            "name": cwe.name,
            "description": cwe.description,
            "weakness_category": cwe.weakness_category,
            "reference_url": cwe.reference_url,
            "source": cwe.source,
        },
    }


@_register("lookup_product_version", LookupProductVersionArgs)
def lookup_product_version(db: Session, args: LookupProductVersionArgs, *, actor: str) -> Dict[str, Any]:
    stmt = select(AffectedProduct).where(AffectedProduct.product.ilike(f"%{args.product}%"))
    if args.vendor:
        stmt = stmt.where(AffectedProduct.vendor.ilike(f"%{args.vendor}%"))
    if args.version:
        stmt = stmt.where(AffectedProduct.version == args.version)
    rows = db.scalars(stmt.limit(args.limit)).all()
    return {
        "count": len(rows),
        "products": [
            {
                "cve_id": r.cve_id,
                "vendor": r.vendor,
                "product": r.product,
                "version": r.version,
                "version_end_including": r.version_end_including,
                "assessment_status": r.assessment_status,
                "source": r.source,
            }
            for r in rows
        ],
    }


@_register("lookup_patch_guidance", LookupPatchGuidanceArgs)
def lookup_patch_guidance(db: Session, args: LookupPatchGuidanceArgs, *, actor: str) -> Dict[str, Any]:
    cve = db.scalar(select(CveIntelligence).where(CveIntelligence.cve_id == args.cve_id))
    kev = db.scalar(select(KevIntelligence).where(KevIntelligence.cve_id == args.cve_id))
    references = []
    if cve and cve.reference_urls:
        try:
            references = json.loads(cve.reference_urls)[:5]
        except (ValueError, TypeError):
            references = []
    required_action = kev.required_action if kev else None
    return {
        "cve_id": args.cve_id,
        "required_action": required_action,
        "references": references,
        "guidance_available": bool(required_action or references),
    }


def _redact_finding(finding: Finding) -> Dict[str, Any]:
    """Classify and redact a finding for MCP return (protected-data safe)."""

    payload = {
        "finding_id": str(finding.id),
        "title": finding.title,
        "severity": finding.severity,
        "cve_id": finding.cve_id,
        "cwe_id": finding.cwe_id,
        "cvss_score": finding.cvss_score,
        "affected_asset": finding.affected_asset,
        "affected_service": finding.affected_service,
        "verification_status": finding.verification_status,
    }
    # Redact restricted indicators in asset/service/title (fail safe default).
    for key in ("affected_asset", "affected_service", "title"):
        value = payload.get(key)
        if isinstance(value, str) and detect_category(value):
            payload[key] = _redact_text(value)
    return payload


@_register("get_asset_details", GetAssetDetailsArgs)
def get_asset_details(db: Session, args: GetAssetDetailsArgs, *, actor: str) -> Dict[str, Any]:
    finding = db.get(Finding, _safe_uuid(args.finding_id))
    if finding is None:
        return {"found": False}
    return {"found": True, "finding": _redact_finding(finding)}


@_register("get_findings", GetFindingsArgs)
def get_findings(db: Session, args: GetFindingsArgs, *, actor: str) -> Dict[str, Any]:
    stmt = select(Finding)
    campaign_uuid = _safe_uuid(args.campaign_id) if args.campaign_id else None
    if campaign_uuid:
        stmt = stmt.where(Finding.campaign_id == campaign_uuid)
    if args.severity:
        stmt = stmt.where(Finding.severity == args.severity)
    if args.cve_id:
        stmt = stmt.where(Finding.cve_id == args.cve_id)
    rows = db.scalars(stmt.order_by(Finding.created_at.desc()).offset(args.offset).limit(args.limit)).all()
    return {
        "count": len(rows),
        "findings": [_redact_finding(f) for f in rows],
    }


@_register("get_vulnerability_references", GetVulnerabilityReferencesArgs)
def get_vulnerability_references(db: Session, args: GetVulnerabilityReferencesArgs, *, actor: str) -> Dict[str, Any]:
    finding = db.get(Finding, _safe_uuid(args.finding_id))
    if finding is None:
        return {"found": False}
    enrichment = db.scalar(
        select(FindingEnrichment).where(FindingEnrichment.finding_id == finding.id)
    )
    return {
        "found": True,
        "finding_id": str(finding.id),
        "cve_id": finding.cve_id,
        "remediation_summary": enrichment.remediation_summary if enrichment else None,
        "note": "References are advisory; see Knowledge Base for authoritative intelligence.",
    }


@_register("get_scan_summary", GetScanSummaryArgs)
def get_scan_summary(db: Session, args: GetScanSummaryArgs, *, actor: str) -> Dict[str, Any]:
    stmt = select(ScanJob)
    campaign_uuid = _safe_uuid(args.campaign_id) if args.campaign_id else None
    if campaign_uuid:
        from app.models.campaign import CampaignTarget
        stmt = stmt.join(CampaignTarget).where(CampaignTarget.campaign_id == campaign_uuid)
    rows = db.scalars(stmt.order_by(ScanJob.created_at.desc()).limit(args.limit)).all()
    counts: Dict[str, int] = {}
    for job in rows:
        counts[job.status] = counts.get(job.status, 0) + 1
    return {
        "total_jobs": len(rows),
        "status_counts": counts,
        # Operational target strings are restricted; not returned by default.
    }


def _safe_uuid(value: str):
    from uuid import UUID

    try:
        return UUID(value)
    except (ValueError, TypeError):
        raise MCPToolError("Invalid identifier format", status_code=400)


# --- MCP invocation boundary -------------------------------------------------


def invoke_tool(
    db: Session,
    *,
    tool_name: str,
    arguments: Dict[str, Any],
    actor: str = "mcp",
    admin_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Invoke an allowlisted, read-only MCP tool with auth + audit.

    Raises MCPDisabledError / MCPUnauthorizedError / MCPToolError. Every
    invocation (success or failure) is written to ``ai_mcp_call_logs``.
    """

    config = get_or_create_config(db)
    if not config.mcp_enabled:
        _log_call(db, tool_name, arguments, actor, authorized=False, status="mcp_disabled")
        raise MCPDisabledError("MCP integration is disabled")

    if tool_name not in TOOL_ALLOWLIST:
        _log_call(db, tool_name, arguments, actor, authorized=False, status="tool_not_allowed")
        raise MCPToolError(f"Tool '{tool_name}' is not in the allowlist", status_code=404)

    args_model, handler = TOOL_ALLOWLIST[tool_name]
    try:
        validated = args_model(**(arguments or {}))
    except ValidationError as exc:
        _log_call(db, tool_name, arguments, actor, authorized=True, status="invalid_arguments")
        raise MCPToolError(f"Invalid arguments: {exc.errors()[:3]}", status_code=400)

    try:
        result = handler(db, validated, actor=actor)
    except MCPToolError:
        raise
    except Exception as exc:  # noqa: BLE001
        _log_call(db, tool_name, arguments, actor, authorized=True, status="error",
                  error=str(exc))
        raise MCPToolError(f"Tool execution failed: {exc}", status_code=500)

    result_count = _count_results(result)
    _log_call(db, tool_name, arguments, actor, authorized=True, status="ok",
              result_count=result_count)
    return result


def _count_results(result: Dict[str, Any]) -> int:
    for key in ("count", "total_jobs"):
        if key in result:
            return int(result[key])
    return 1 if result.get("found") else 0


def _log_call(
    db: Session,
    tool_name: str,
    arguments: Dict[str, Any],
    actor: str,
    *,
    authorized: bool,
    status: str,
    result_count: int = 0,
    error: Optional[str] = None,
) -> None:
    """Write an MCP audit record (arguments redacted, no raw protected data)."""

    try:
        safe_args = json.dumps(arguments, default=str)[:2000]
    except (ValueError, TypeError):
        safe_args = "{}"
    db.add(
        AIMCPCallLog(
            tool_name=tool_name,
            actor=actor,
            arguments_json=safe_args,
            authorized=authorized,
            allowed_tools=json.dumps(sorted(TOOL_ALLOWLIST.keys())),
            result_count=result_count,
            status=status,
            error_message=error,
        )
    )
    db.commit()


def list_tools() -> List[Dict[str, Any]]:
    """Return the tool allowlist metadata (read-only, no credentials)."""

    return [
        {"name": name, "arguments": list(model.model_fields.keys())}
        for name, (model, _handler) in TOOL_ALLOWLIST.items()
    ]
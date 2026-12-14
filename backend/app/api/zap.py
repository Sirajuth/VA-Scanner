"""OWASP ZAP integration API (Phase 6).

Endpoints cover scanner health/version, capability discovery, profile and
policy transparency, server-side configuration validation, scan initiation for
an authorized asset or campaign target, and result retrieval.

Generic lifecycle endpoints (status, events, cancellation, retry) are reused
from ``/api/v1/scans``; no duplicate scan-management routes are created here.
The ZAP API key is never exposed through any endpoint.
"""

from __future__ import annotations

from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from app.api.errors import api_error, not_found
from app.config import settings
from app.db.session import get_db
from app.models.nmap import ScanArtifact
from app.models.scan import ScanJob
from app.schemas.finding import FindingResponse
from app.schemas.scan import ScanJobResponse
from app.schemas.zap import (
    ZapArtifactResponse,
    ZapCapabilitiesResponse,
    ZapConfigValidationRequest,
    ZapConfigValidationResponse,
    ZapHealthResponse,
    ZapOpenApiImportRequest,
    ZapOpenApiImportResponse,
    ZapPolicyResponse,
    ZapProfileInfo,
    ZapProfilesResponse,
    ZapProgressResponse,
    ZapResultsResponse,
    ZapScanStartRequest,
    ZapScanStartResponse,
    ZapVersionResponse,
)
from app.services import artifact_store
from app.services.nmap_service import resolve_campaign_target
from app.services.target_scope import describe_scope_limits
from app.services.zap_profiles import (
    ACTIVE_POLICY,
    PROFILE_DEFAULTS,
    SCAN_MODE_DESCRIPTIONS,
    SCAN_PROFILES,
    blocked_active_scanner_ids,
    normalize_zap_config,
)
from app.services.zap_service import (
    create_zap_job,
    execution_metadata,
    fetch_artifacts,
    fetch_findings,
    validate_zap_scan_request,
)
from app.services.zap_url_scope import (
    describe_web_scope,
    validate_openapi_document_url,
    validate_web_target,
)

router = APIRouter(prefix="/zap", tags=["zap"])


def _load_zap_job(db: Session, job_id: UUID) -> ScanJob:
    job = db.get(ScanJob, job_id)
    if job is None:
        raise not_found("Scan job")
    if job.scanner_type != "zap":
        raise api_error(409, f"Scan job {job_id} is not a ZAP job")
    return job


def _probe_zap_worker(timeout: int = 20) -> dict:
    """Return the worker ZAP health probe payload (never includes the key).

    Delegates to the shared bounded probe so a saturated ``scans`` queue can
    never make ZAP look unreachable; returns a sanitized ``unknown`` payload when
    the probe cannot complete.
    """

    from app.services.scanner_health import probe_scanner_health

    return probe_scanner_health("app.workers.scan_tasks.zap_health_probe")


# ---------------------------------------------------------------------------
# Health, version, profiles, policy, capabilities
# ---------------------------------------------------------------------------


@router.get("/health", response_model=ZapHealthResponse)
def zap_health() -> ZapHealthResponse:
    """Report ZAP service availability as seen by the execution worker."""

    probe = _probe_zap_worker()
    return ZapHealthResponse(
        ok=bool(probe.get("ok")),
        message=probe.get("message") or "",
        version=probe.get("version"),
        details=probe.get("details") or {},
        status=probe.get("status") or "unknown",
    )


@router.get("/version", response_model=ZapVersionResponse)
def zap_version() -> ZapVersionResponse:
    """Return the pinned ZAP version and the version reported by the service."""

    probe = _probe_zap_worker()
    return ZapVersionResponse(
        pinned_version=settings.ZAP_PINNED_VERSION,
        detected_version=probe.get("version"),
        ok=bool(probe.get("ok")),
        message=probe.get("message") or "",
    )


@router.get("/capabilities", response_model=ZapCapabilitiesResponse)
def zap_capabilities() -> ZapCapabilitiesResponse:
    """Report runtime capabilities (AJAX Spider, OpenAPI) of the ZAP service."""

    probe = _probe_zap_worker()
    details = probe.get("details") or {}
    version = probe.get("version")
    return ZapCapabilitiesResponse(
        enabled=bool(settings.ZAP_ENABLED),
        version=version,
        pinned_version=settings.ZAP_PINNED_VERSION,
        version_matches_pinned=(version == settings.ZAP_PINNED_VERSION) if version else None,
        ajax_spider_available=bool(details.get("ajax_spider_available")),
        openapi_available=bool(details.get("openapi_available")),
        # Report that a key is configured; never expose the key value.
        api_key_configured=bool(details.get("api_key_configured")),
        reason=None if probe.get("ok") else (probe.get("message") or "ZAP service unavailable"),
    )


@router.get("/profiles", response_model=ZapProfilesResponse)
def list_profiles() -> ZapProfilesResponse:
    """List supported ZAP scan profiles and their defaults."""

    profiles = [
        ZapProfileInfo(
            name=name,
            label=info["label"],
            description=info["description"],
            min_timeout_seconds=int(info["min_timeout_seconds"]),
            max_timeout_seconds=int(info["max_timeout_seconds"]),
            default_scan_mode=info["default_scan_mode"],
            allows_active=bool(info["allows_active"]),
            allowed_overrides=list(info["allowed_overrides"]),
            defaults=dict(PROFILE_DEFAULTS[name]),
        )
        for name, info in SCAN_PROFILES.items()
    ]
    limits = describe_scope_limits()
    limits.update(
        {
            "max_timeout_seconds": settings.ZAP_MAX_TIMEOUT_SECONDS,
            "max_crawl_duration_seconds": settings.ZAP_MAX_CRAWL_DURATION_SECONDS,
            "max_active_scan_duration_seconds": settings.ZAP_MAX_ACTIVE_SCAN_DURATION_SECONDS,
            "max_ajax_duration_seconds": settings.ZAP_MAX_AJAX_CRAWL_DURATION_SECONDS,
            "max_urls": settings.ZAP_MAX_URLS,
            "max_depth": settings.ZAP_MAX_DEPTH,
            "max_request_rate": settings.ZAP_MAX_REQUEST_RATE,
            "scan_modes": ["passive", "active"],
            "scan_mode_descriptions": dict(SCAN_MODE_DESCRIPTIONS),
            "default_config": dict(PROFILE_DEFAULTS["quick"]),
        }
    )
    return ZapProfilesResponse(
        profiles=profiles,
        defaults=dict(PROFILE_DEFAULTS["quick"]),
        limits=limits,
    )


@router.get("/profiles/{profile_name}", response_model=ZapProfileInfo)
def get_profile(profile_name: str) -> ZapProfileInfo:
    """Return a single ZAP scan profile definition."""

    key = profile_name.strip().lower()
    if key not in SCAN_PROFILES:
        raise not_found("ZAP profile")
    info = SCAN_PROFILES[key]
    return ZapProfileInfo(
        name=key,
        label=info["label"],
        description=info["description"],
        min_timeout_seconds=int(info["min_timeout_seconds"]),
        max_timeout_seconds=int(info["max_timeout_seconds"]),
        default_scan_mode=info["default_scan_mode"],
        allows_active=bool(info["allows_active"]),
        allowed_overrides=list(info["allowed_overrides"]),
        defaults=dict(PROFILE_DEFAULTS[key]),
    )


@router.get("/policies", response_model=ZapPolicyResponse)
def list_policies() -> ZapPolicyResponse:
    """Expose the active-scan safety policy and blocked rule IDs."""

    blocked = list(blocked_active_scanner_ids())
    return ZapPolicyResponse(
        active_policy=ACTIVE_POLICY,
        blocked_active_scanner_ids=blocked,
        policy=(
            "Active scanning uses a conservative policy. Rules that can cause "
            "denial of service, exhaust resources, modify/delete data, brute-force "
            "authentication or otherwise disrupt the target are excluded by default "
            "and cannot be enabled through the API. Severity alone never determines "
            "safety."
        ),
        severity_note=(
            "ZAP reports High/Medium/Low/Informational risks. These are preserved "
            "as-is; no alert is escalated to Critical because ZAP does not report "
            "that level."
        ),
    )


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


@router.post("/validate", response_model=ZapConfigValidationResponse)
def validate_configuration(
    payload: ZapConfigValidationRequest, db: Session = Depends(get_db)
) -> ZapConfigValidationResponse:
    """Validate a ZAP scan configuration and preview the target scope."""

    normalized, errors, warnings = normalize_zap_config(payload.profile, payload.config)
    target: Optional[str] = None
    target_kind: Optional[str] = None
    scope_info: dict = {}

    if payload.campaign_target_id is not None or payload.asset_id is not None:
        campaign_target, error = resolve_campaign_target(
            db,
            campaign_target_id=payload.campaign_target_id,
            asset_id=payload.asset_id,
        )
        if campaign_target is None:
            errors.append(error or "Target not found")
        else:
            scope = validate_web_target(campaign_target.target)
            target, target_kind = campaign_target.target, "web"
            if not scope.ok:
                errors.append(f"Target rejected: {scope.error}")
            else:
                scope_info = describe_web_scope(scope)

    return ZapConfigValidationResponse(
        valid=not errors,
        errors=errors,
        warnings=warnings,
        normalized_config=normalized,
        target=target,
        target_kind=target_kind,
        scope=scope_info,
    )


# ---------------------------------------------------------------------------
# Scan initiation
# ---------------------------------------------------------------------------


@router.post(
    "/scans", response_model=ZapScanStartResponse, status_code=status.HTTP_201_CREATED
)
def start_zap_scan(
    payload: ZapScanStartRequest, db: Session = Depends(get_db)
) -> ZapScanStartResponse:
    """Start a ZAP scan for an authorized asset or campaign target.

    Active scanning requires BOTH an authorization acknowledgement and an
    explicit ``active_scan_confirmed`` flag; the backend enforces both and
    records an audit event.
    """

    campaign_target, error = resolve_campaign_target(
        db,
        campaign_target_id=payload.campaign_target_id,
        asset_id=payload.asset_id,
    )
    if campaign_target is None:
        raise api_error(422, error or "Target not found")

    # Determine whether the (normalised) config actually requests active mode
    # before validating authorization, so we can enforce the confirmation gate.
    normalized, normalize_errors, _warnings = normalize_zap_config(
        payload.profile, payload.config
    )
    requests_active = bool(normalized.get("enable_active_scan"))
    if requests_active and not payload.active_scan_confirmed:
        raise api_error(
            422,
            "Active scanning requires an explicit active_scan_confirmed "
            "confirmation in addition to the authorization acknowledgement.",
        )

    prepared, errors = validate_zap_scan_request(
        campaign_target,
        payload.profile,
        payload.config,
        payload.authorization_acknowledged,
    )
    if prepared is None:
        raise api_error(422, "; ".join(errors))

    job = create_zap_job(db, prepared, actor="api")
    db.refresh(job)
    return ZapScanStartResponse(
        scan_job_id=job.id,
        status=job.status,
        profile=job.profile,
        target=prepared.scope.url,
        campaign_target_id=campaign_target.id,
        campaign_id=campaign_target.campaign_id,
        scan_mode=prepared.config["scan_mode"],
        active_scan=bool(prepared.config["enable_active_scan"]),
        config=prepared.config,
        warnings=prepared.warnings,
        message="ZAP scan queued. Execution continues if you navigate away.",
    )


# ---------------------------------------------------------------------------
# Results / progress / artifacts
# ---------------------------------------------------------------------------


def _artifact_payload(artifact) -> ZapArtifactResponse:
    return ZapArtifactResponse.model_validate(artifact, from_attributes=True)


@router.get("/scans/{job_id}/results", response_model=ZapResultsResponse)
def get_zap_results(job_id: UUID, db: Session = Depends(get_db)) -> ZapResultsResponse:
    """Return the complete persisted result set for a ZAP scan job."""

    job = _load_zap_job(db, job_id)
    findings = fetch_findings(db, job_id)
    artifacts = fetch_artifacts(db, job_id)
    metadata = execution_metadata(job)
    return ZapResultsResponse(
        scan_job=ScanJobResponse.model_validate(job, from_attributes=True),
        execution=metadata,
        summary=metadata.get("summary", {}) or {},
        findings=[
            FindingResponse.model_validate(finding, from_attributes=True)
            for finding in findings
        ],
        artifacts=[_artifact_payload(artifact) for artifact in artifacts],
    )


@router.get("/scans/{job_id}/alerts", response_model=List[FindingResponse])
def get_zap_alerts(job_id: UUID, db: Session = Depends(get_db)) -> List[FindingResponse]:
    """Return normalised findings (alerts) for a ZAP scan job."""

    _load_zap_job(db, job_id)
    return [
        FindingResponse.model_validate(finding, from_attributes=True)
        for finding in fetch_findings(db, job_id)
    ]


@router.get("/scans/{job_id}/statistics")
def get_zap_statistics(job_id: UUID, db: Session = Depends(get_db)) -> dict:
    """Return execution statistics for a ZAP scan job."""

    job = _load_zap_job(db, job_id)
    metadata = execution_metadata(job)
    return {
        "scan_job_id": str(job.id),
        "status": job.status,
        "profile": job.profile,
        "scanner_version": job.scanner_version,
        "summary": metadata.get("summary", {}) or {},
        "execution": metadata,
    }


@router.get("/scans/{job_id}/progress", response_model=ZapProgressResponse)
def get_zap_progress(job_id: UUID, db: Session = Depends(get_db)) -> ZapProgressResponse:
    """Return live ZAP progress derived from real ZAP status (no fake percentages)."""

    job = _load_zap_job(db, job_id)
    metadata = execution_metadata(job)
    summary = metadata.get("summary", {}) or {}
    return ZapProgressResponse(
        scan_job_id=job.id,
        status=job.status,
        progress_state=job.progress_state,
        scan_mode=metadata.get("scan_mode"),
        spider_urls_discovered=summary.get("urls_discovered"),
        alerts=summary.get("alerts"),
    )


@router.get("/scans/{job_id}/artifacts", response_model=List[ZapArtifactResponse])
def get_zap_artifacts(job_id: UUID, db: Session = Depends(get_db)) -> List[ZapArtifactResponse]:
    """Return raw artifact metadata (alert JSON, spider results, log)."""

    _load_zap_job(db, job_id)
    return [_artifact_payload(artifact) for artifact in fetch_artifacts(db, job_id)]


@router.get("/scans/{job_id}/artifacts/{artifact_id}")
def get_zap_artifact_content(
    job_id: UUID,
    artifact_id: UUID,
    db: Session = Depends(get_db),
    max_bytes: int = Query(262144, ge=1024, le=4_194_304),
) -> PlainTextResponse:
    """Return the raw content of a stored artifact (bounded read)."""

    _load_zap_job(db, job_id)
    artifact = db.get(ScanArtifact, artifact_id)
    if artifact is None or artifact.scan_job_id != job_id:
        raise not_found("Artifact")
    try:
        content = artifact_store.read_artifact_text(artifact.file_path, limit=max_bytes)
    except ValueError as exc:
        raise api_error(409, str(exc))
    except FileNotFoundError:
        raise not_found("Artifact file")
    return PlainTextResponse(
        content,
        media_type=artifact.content_type or "text/plain",
        headers={
            "X-Artifact-Sha256": artifact.checksum or "",
            "X-Artifact-Size": str(artifact.size_bytes or 0),
            "X-Artifact-Truncated": "true" if artifact.truncated else "false",
        },
    )


# ---------------------------------------------------------------------------
# OpenAPI import (validated, in-scope; executed by the worker)
# ---------------------------------------------------------------------------


@router.post("/openapi/import", response_model=ZapOpenApiImportResponse)
def openapi_import(
    payload: ZapOpenApiImportRequest, db: Session = Depends(get_db)
) -> ZapOpenApiImportResponse:
    """Validate an OpenAPI document URL for an in-scope authorized target.

    Importing an OpenAPI document never triggers a scan on its own; the user
    must explicitly start a scan. URL fetching is restricted to the authorized
    target host and rejects cloud metadata / internal infrastructure (SSRF).
    """

    campaign_target, error = resolve_campaign_target(
        db,
        campaign_target_id=payload.campaign_target_id,
        asset_id=payload.asset_id,
    )
    if campaign_target is None:
        raise api_error(422, error or "Target not found")

    scope = validate_web_target(campaign_target.target)
    if not scope.ok:
        raise api_error(422, f"Target rejected: {scope.error}")

    warnings: List[str] = []
    if payload.openapi_url is None:
        raise api_error(422, "openapi_url is required")

    doc_url = str(payload.openapi_url)
    # The OpenAPI document is fetched SERVER-SIDE by ZAP, so its URL is a
    # classic SSRF vector. Unlike a scan *target* (where loopback/private
    # addresses are legitimate authorized targets), an OpenAPI document must
    # never be fetched from internal infrastructure, cloud metadata, or
    # loopback services (Redis/Postgres/metadata). The *scan target* scope is
    # enforced separately at execution: every imported endpoint must stay in
    # scope.
    doc_scope = validate_openapi_document_url(doc_url)
    if not doc_scope.ok:
        raise api_error(422, f"OpenAPI document URL rejected: {doc_scope.error}")

    warnings.append(
        "Importing an OpenAPI document does not start a scan. Start a scan "
        "explicitly; the document is imported at scan time inside the worker."
    )
    warnings.append(
        "Only endpoints within the authorized target scope are scanned; the "
        "document host does not itself authorize additional scope."
    )
    return ZapOpenApiImportResponse(
        ok=True,
        message="OpenAPI document URL validated and accepted for import at scan time.",
        validated_url=doc_url,
        target=scope.url,
        warnings=warnings,
        import_metadata={
            "openapi_url": doc_url,
            "target": scope.url,
            "host": scope.host,
            "max_bytes": settings.ZAP_OPENAPI_MAX_BYTES,
            "fetch_timeout_seconds": settings.ZAP_OPENAPI_FETCH_TIMEOUT_SECONDS,
            "note": "Imported via ZAP's OpenAPI add-on; no automatic scan is triggered.",
        },
    )

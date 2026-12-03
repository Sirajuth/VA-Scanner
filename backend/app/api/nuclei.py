"""Nuclei integration API (Phase 5).

Endpoints cover scanner health/version, profile discovery, template status,
server-side configuration validation, scan initiation for an authorized asset
or campaign target, and result retrieval.

Generic lifecycle endpoints (status, events, cancellation, retry) are reused
from ``/api/v1/scans``; no duplicate scan-management routes are created here.
"""

from __future__ import annotations

import json
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from app.api.errors import api_error, not_found
from app.db.session import get_db
from app.models.nmap import ScanArtifact
from app.models.scan import ScanJob
from app.schemas.finding import FindingResponse
from app.schemas.nuclei import (
    NucleiArtifactResponse,
    NucleiConfigValidationRequest,
    NucleiConfigValidationResponse,
    NucleiHealthResponse,
    NucleiProfilesResponse,
    NucleiProfileInfo,
    NucleiResultsResponse,
    NucleiScanStartRequest,
    NucleiScanStartResponse,
    NucleiTemplatesStatusResponse,
)
from app.schemas.scan import ScanJobResponse
from app.config import settings
from app.services import artifact_store
from app.services.nuclei_profiles import (
    PROFILE_DEFAULTS,
    SCAN_PROFILES,
    blocked_tags,
    build_nuclei_argv,
    normalize_nuclei_config,
)
from app.services.nmap_service import resolve_campaign_target
from app.services.nuclei_service import (
    create_nuclei_job,
    execution_metadata,
    fetch_artifacts,
    fetch_findings,
    validate_nuclei_scan_request,
)
from app.services.target_scope import describe_scope_limits, validate_nmap_target

router = APIRouter(prefix="/nuclei", tags=["nuclei"])


def _load_nuclei_job(db: Session, job_id: UUID) -> ScanJob:
    job = db.get(ScanJob, job_id)
    if job is None:
        raise not_found("Scan job")
    if job.scanner_type != "nuclei":
        raise api_error(409, f"Scan job {job_id} is not a Nuclei job")
    return job


# ---------------------------------------------------------------------------
# Health, version, profiles, template status
# ---------------------------------------------------------------------------


@router.get("/health", response_model=NucleiHealthResponse)
def nuclei_health() -> NucleiHealthResponse:
    """Report Nuclei availability inside the scanner execution environment.

    The API image intentionally ships without scanner binaries, so the accurate
    signal comes from the Celery worker that actually executes Nuclei.
    """

    try:
        from app.workers.celery_app import app as celery_app

        result = celery_app.send_task(
            "app.workers.scan_tasks.nuclei_health_probe", queue="scans"
        ).get(timeout=15)
        return NucleiHealthResponse(
            ok=bool(result.get("ok")),
            message=result.get("message") or "",
            version=result.get("version"),
            details=result.get("details") or {},
        )
    except Exception as exc:  # pragma: no cover - defensive
        return NucleiHealthResponse(
            ok=False,
            message=f"Scanner worker unreachable: {exc}",
            version=None,
            details={},
        )


@router.get("/version")
def nuclei_version() -> dict:
    """Return the pinned Nuclei version and the worker-reported version."""

    try:
        from app.workers.celery_app import app as celery_app

        result = celery_app.send_task(
            "app.workers.scan_tasks.nuclei_health_probe", queue="scans"
        ).get(timeout=15)
        return {
            "pinned_version": settings.NUCLEI_PINNED_VERSION,
            "detected_version": result.get("version"),
            "ok": bool(result.get("ok")),
            "message": result.get("message") or "",
        }
    except Exception as exc:  # pragma: no cover - broker/worker unavailable
        return {
            "pinned_version": settings.NUCLEI_PINNED_VERSION,
            "detected_version": None,
            "ok": False,
            "message": f"Scanner worker unreachable: {exc}",
        }


@router.get("/profiles", response_model=NucleiProfilesResponse)
def list_profiles() -> NucleiProfilesResponse:
    """List the supported Nuclei scan profiles and their defaults."""

    profiles = [
        NucleiProfileInfo(
            name=name,
            label=info["label"],
            description=info["description"],
            min_timeout_seconds=int(info["min_timeout_seconds"]),
            max_timeout_seconds=int(info["max_timeout_seconds"]),
            allowed_overrides=list(info["allowed_overrides"]),
            defaults=dict(PROFILE_DEFAULTS[name]),
        )
        for name, info in SCAN_PROFILES.items()
    ]
    limits = describe_scope_limits()
    limits.update(
        {
            "max_rate_limit": settings.NUCLEI_MAX_RATE_LIMIT,
            "max_concurrency": settings.NUCLEI_MAX_CONCURRENCY,
            "max_retries": settings.NUCLEI_MAX_RETRIES,
            "max_template_ids": settings.NUCLEI_MAX_TEMPLATE_IDS,
            "valid_severities": ["critical", "high", "medium", "low", "info"],
            "default_config": dict(PROFILE_DEFAULTS["quick"]),
        }
    )
    return NucleiProfilesResponse(
        profiles=profiles,
        defaults=dict(PROFILE_DEFAULTS["quick"]),
        limits=limits,
    )


@router.get("/profiles/{profile_name}", response_model=NucleiProfileInfo)
def get_profile(profile_name: str) -> NucleiProfileInfo:
    """Return a single Nuclei scan profile definition."""

    key = profile_name.strip().lower()
    if key not in SCAN_PROFILES:
        raise not_found("Nuclei profile")
    info = SCAN_PROFILES[key]
    return NucleiProfileInfo(
        name=key,
        label=info["label"],
        description=info["description"],
        min_timeout_seconds=int(info["min_timeout_seconds"]),
        max_timeout_seconds=int(info["max_timeout_seconds"]),
        allowed_overrides=list(info["allowed_overrides"]),
        defaults=dict(PROFILE_DEFAULTS[key]),
    )


@router.get("/templates/status", response_model=NucleiTemplatesStatusResponse)
def templates_status() -> NucleiTemplatesStatusResponse:
    """Report the installed Nuclei template inventory and update status.

    Templates are installed in the worker image at build time (pinned). Updates
    are explicit operational actions, never triggered by a scan.

    The API container intentionally ships without templates, so the accurate
    inventory comes from the Celery worker health probe.
    """

    probe = _probe_nuclei_worker()
    details = probe.get("details") or {}
    available = bool(details.get("template_dir_available"))
    return NucleiTemplatesStatusResponse(
        template_dir=settings.NUCLEI_TEMPLATE_DIR,
        available=available,
        template_count=int(details.get("template_count") or 0),
        pinned_nuclei_version=settings.NUCLEI_PINNED_VERSION,
        note=(
            "Templates are pinned in the scanner worker image. Update by rebuilding "
            "the image or running an explicit update job; scans never auto-update."
        ),
    )


def _probe_nuclei_worker() -> dict:
    """Return the worker health probe payload, or an empty details dict."""

    try:
        from app.workers.celery_app import app as celery_app

        return celery_app.send_task(
            "app.workers.scan_tasks.nuclei_health_probe", queue="scans"
        ).get(timeout=15)
    except Exception:  # pragma: no cover - broker/worker unavailable
        return {"ok": False, "details": {}}


@router.get("/templates/catalog")
def templates_catalog() -> dict:
    """Return the template safety policy and inventory summary.

    A full on-disk template catalog is intentionally not exposed; only the
    safety policy (blocked tags), the configured directory and the installed
    count are reported, so the API container (which has no templates) can serve
    this without reaching into the worker filesystem.
    """

    from app.services.nuclei_profiles import BLOCKED_TEMPLATE_TAGS

    probe = _probe_nuclei_worker()
    details = probe.get("details") or {}
    available = bool(details.get("template_dir_available"))
    return {
        "template_dir": settings.NUCLEI_TEMPLATE_DIR,
        "available": available,
        "template_count": int(details.get("template_count") or 0),
        "categories": sorted(BLOCKED_TEMPLATE_TAGS),
        "blocked_tags": sorted(BLOCKED_TEMPLATE_TAGS),
        "policy": (
            "DoS, brute-force, fuzzing, credential-guessing, intrusive, "
            "destructive and exploit templates are excluded by default and "
            "cannot be enabled through the API."
        ),
    }


@router.get("/templates/update-status")
def templates_update_status() -> dict:
    """Report template update status (explicit operation, not automatic)."""

    return {
        "auto_update": False,
        "pinned_nuclei_version": settings.NUCLEI_PINNED_VERSION,
        "last_update": None,
        "note": (
            "Template updates are explicit operational actions performed by "
            "rebuilding the scanner worker image with a newer pinned template "
            "revision. The platform never downloads templates during a scan."
        ),
    }


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


@router.post("/validate", response_model=NucleiConfigValidationResponse)
def validate_configuration(
    payload: NucleiConfigValidationRequest, db: Session = Depends(get_db)
) -> NucleiConfigValidationResponse:
    """Validate a Nuclei scan configuration and preview the argument list."""

    normalized, errors, warnings = normalize_nuclei_config(
        payload.profile, payload.config
    )
    target: Optional[str] = None
    target_kind: Optional[str] = None
    argv_preview: List[str] = []

    if payload.campaign_target_id is not None or payload.asset_id is not None:
        campaign_target, error = resolve_campaign_target(
            db,
            campaign_target_id=payload.campaign_target_id,
            asset_id=payload.asset_id,
        )
        if campaign_target is None:
            errors.append(error or "Target not found")
        else:
            scope = validate_nmap_target(campaign_target.target)
            target, target_kind = scope.target, scope.kind
            if not scope.ok:
                errors.append(f"Target rejected: {scope.error}")
            warnings.extend(scope.warnings)

    if not errors:
        argv_preview, arg_warnings = build_nuclei_argv(
            normalized, target or "<target>", "<artifact_dir>/nuclei.jsonl"
        )
        warnings.extend(arg_warnings)

    return NucleiConfigValidationResponse(
        valid=not errors,
        errors=errors,
        warnings=warnings,
        normalized_config=normalized,
        target=target,
        target_kind=target_kind,
        argv_preview=argv_preview,
    )


# ---------------------------------------------------------------------------
# Scan initiation
# ---------------------------------------------------------------------------


@router.post(
    "/scans", response_model=NucleiScanStartResponse, status_code=status.HTTP_201_CREATED
)
def start_nuclei_scan(
    payload: NucleiScanStartRequest, db: Session = Depends(get_db)
) -> NucleiScanStartResponse:
    """Start a Nuclei scan for an authorized asset or campaign target.

    The job is persisted immediately and handed to the existing Phase 3
    transactional outbox; execution happens asynchronously in the Celery worker.
    """

    campaign_target, error = resolve_campaign_target(
        db,
        campaign_target_id=payload.campaign_target_id,
        asset_id=payload.asset_id,
    )
    if campaign_target is None:
        raise api_error(422, error or "Target not found")

    prepared, errors = validate_nuclei_scan_request(
        campaign_target,
        payload.profile,
        payload.config,
        payload.authorization_acknowledged,
    )
    if prepared is None:
        raise api_error(422, "; ".join(errors))

    job = create_nuclei_job(db, prepared, actor="api")
    db.refresh(job)
    return NucleiScanStartResponse(
        scan_job_id=job.id,
        status=job.status,
        profile=job.profile,
        target=prepared.target,
        campaign_target_id=campaign_target.id,
        campaign_id=campaign_target.campaign_id,
        config=prepared.config,
        warnings=prepared.warnings,
        message="Nuclei scan queued. Execution continues if you navigate away.",
    )


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


def _artifact_payload(artifact) -> NucleiArtifactResponse:
    return NucleiArtifactResponse.model_validate(artifact, from_attributes=True)


@router.get("/scans/{job_id}/results", response_model=NucleiResultsResponse)
def get_nuclei_results(
    job_id: UUID, db: Session = Depends(get_db)
) -> NucleiResultsResponse:
    """Return the complete persisted result set for a Nuclei scan job."""

    job = _load_nuclei_job(db, job_id)
    findings = fetch_findings(db, job_id)
    artifacts = fetch_artifacts(db, job_id)
    metadata = execution_metadata(job)

    return NucleiResultsResponse(
        scan_job=ScanJobResponse.model_validate(job, from_attributes=True),
        execution=metadata,
        summary=metadata.get("summary", {}) or {},
        findings=[
            FindingResponse.model_validate(finding, from_attributes=True)
            for finding in findings
        ],
        artifacts=[_artifact_payload(artifact) for artifact in artifacts],
    )


@router.get("/scans/{job_id}/findings", response_model=List[FindingResponse])
def get_nuclei_findings(
    job_id: UUID, db: Session = Depends(get_db)
) -> List[FindingResponse]:
    """Return normalised findings for a Nuclei scan job."""

    _load_nuclei_job(db, job_id)
    return [
        FindingResponse.model_validate(finding, from_attributes=True)
        for finding in fetch_findings(db, job_id)
    ]


@router.get("/scans/{job_id}/artifacts", response_model=List[NucleiArtifactResponse])
def get_nuclei_artifacts(
    job_id: UUID, db: Session = Depends(get_db)
) -> List[NucleiArtifactResponse]:
    """Return raw artifact metadata (JSONL / execution log) for a scan job."""

    _load_nuclei_job(db, job_id)
    return [_artifact_payload(artifact) for artifact in fetch_artifacts(db, job_id)]


@router.get("/scans/{job_id}/artifacts/{artifact_id}")
def get_nuclei_artifact_content(
    job_id: UUID,
    artifact_id: UUID,
    db: Session = Depends(get_db),
    max_bytes: int = Query(262144, ge=1024, le=4_194_304),
) -> PlainTextResponse:
    """Return the raw content of a stored artifact (bounded read)."""

    _load_nuclei_job(db, job_id)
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


@router.get("/scans/{job_id}/statistics")
def get_nuclei_statistics(
    job_id: UUID, db: Session = Depends(get_db)
) -> dict:
    """Return execution statistics for a Nuclei scan job."""

    job = _load_nuclei_job(db, job_id)
    metadata = execution_metadata(job)
    return {
        "scan_job_id": str(job.id),
        "status": job.status,
        "profile": job.profile,
        "scanner_version": job.scanner_version,
        "summary": metadata.get("summary", {}) or {},
        "execution": metadata,
    }
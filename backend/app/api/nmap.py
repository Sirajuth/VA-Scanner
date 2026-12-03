"""Nmap integration API (Phase 4).

Endpoints cover profile/NSE discovery, server-side configuration validation,
scan initiation for an authorized asset or campaign target, and result retrieval.

Generic lifecycle endpoints (status, events, cancellation, retry) are reused from
``/api/v1/scans``; no duplicate scan-management routes are created here.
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
from app.schemas.nmap import (
    NmapArtifactResponse,
    NmapConfigValidationRequest,
    NmapConfigValidationResponse,
    NmapHostResponse,
    NmapPortResponse,
    NmapProfileInfo,
    NmapProfilesResponse,
    NmapResultsResponse,
    NmapScanStartRequest,
    NmapScanStartResponse,
    NmapScriptResponse,
    NseCatalogResponse,
    NseProfileInfo,
    NseScriptInfo,
)
from app.schemas.scan import ScanJobResponse
from app.services import artifact_store
from app.services.nmap_profiles import (
    APPROVED_NSE_SCRIPTS,
    DEFAULT_CONFIG,
    NSE_PROFILES,
    PROFILE_DEFAULTS,
    SCAN_PROFILES,
    build_nmap_argv,
    installed_nse_scripts,
    normalize_scan_config,
    script_availability,
)
from app.services.nmap_service import (
    create_nmap_job,
    execution_metadata,
    fetch_artifacts,
    fetch_findings,
    fetch_hosts,
    fetch_ports,
    fetch_scripts,
    resolve_campaign_target,
    validate_scan_request,
)
from app.services.scanner_adapters import get_adapter
from app.services.target_scope import describe_scope_limits, validate_nmap_target

router = APIRouter(prefix="/nmap", tags=["nmap"])


def _load_job(db: Session, job_id: UUID) -> ScanJob:
    job = db.get(ScanJob, job_id)
    if job is None:
        raise not_found("Scan job")
    if job.scanner_type != "nmap":
        raise api_error(409, f"Scan job {job_id} is not an Nmap job")
    return job


# ---------------------------------------------------------------------------
# Profiles and NSE catalog
# ---------------------------------------------------------------------------


@router.get("/health")
def nmap_health(db: Session = Depends(get_db)) -> dict:
    """Report Nmap availability inside the scanner execution environment.

    The API image intentionally ships without scanner binaries, so the accurate
    signal comes from the Celery worker that actually executes Nmap. Falls back to
    a graceful degraded response if the worker cannot be reached.
    """

    try:
        from app.workers.celery_app import app as celery_app
        from app.workers.scan_tasks import nmap_health_probe

        result = celery_app.send_task(
            "app.workers.scan_tasks.nmap_health_probe", queue="scans"
        ).get(timeout=15)
        return result
    except Exception as exc:  # pragma: no cover - broker/worker unavailable
        return {
            "ok": False,
            "message": f"Scanner worker unreachable: {exc}",
            "version": None,
            "details": {},
        }


@router.get("/profiles", response_model=NmapProfilesResponse)
def list_profiles() -> NmapProfilesResponse:
    """List the supported Nmap scan profiles and their defaults."""

    profiles = [
        NmapProfileInfo(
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
            "timing_min": 2,
            "timing_max": 4,
            "port_presets": ["top100", "top1000", "all", "custom"],
            "default_config": dict(DEFAULT_CONFIG),
        }
    )
    return NmapProfilesResponse(
        profiles=profiles, defaults=dict(DEFAULT_CONFIG), limits=limits
    )


@router.get("/profiles/{profile_name}", response_model=NmapProfileInfo)
def get_profile(profile_name: str) -> NmapProfileInfo:
    """Return a single scan profile definition."""

    key = profile_name.strip().lower()
    if key not in SCAN_PROFILES:
        raise not_found("Nmap profile")
    info = SCAN_PROFILES[key]
    return NmapProfileInfo(
        name=key,
        label=info["label"],
        description=info["description"],
        min_timeout_seconds=int(info["min_timeout_seconds"]),
        max_timeout_seconds=int(info["max_timeout_seconds"]),
        allowed_overrides=list(info["allowed_overrides"]),
        defaults=dict(PROFILE_DEFAULTS[key]),
    )


@router.get("/nse-catalog", response_model=NseCatalogResponse)
def nse_catalog() -> NseCatalogResponse:
    """Return the approved NSE allowlist and the predefined NSE profiles."""

    scripts = [
        NseScriptInfo(
            script_id=meta.script_id,
            summary=meta.summary,
            category=meta.category,
            title=meta.title,
            severity=meta.severity,
            cves=list(meta.cves),
            installed=script_availability(meta.script_id),
        )
        for meta in APPROVED_NSE_SCRIPTS.values()
    ]
    inventory = installed_nse_scripts()
    profiles = [
        NseProfileInfo(
            name=name,
            label=info["label"],
            description=info["description"],
            scripts=list(info["scripts"]),
        )
        for name, info in NSE_PROFILES.items()
    ]
    return NseCatalogResponse(
        profiles=profiles,
        scripts=scripts,
        inventory_available=bool(inventory),
        approved_script_count=len(APPROVED_NSE_SCRIPTS),
    )


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


@router.post("/validate", response_model=NmapConfigValidationResponse)
def validate_configuration(
    payload: NmapConfigValidationRequest, db: Session = Depends(get_db)
) -> NmapConfigValidationResponse:
    """Validate a scan configuration and preview the resulting argument list."""

    normalized, errors, warnings = normalize_scan_config(payload.profile, payload.config)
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
        argv_preview, arg_warnings = build_nmap_argv(
            normalized, target or "<target>", "<artifact_dir>/nmap.xml"
        )
        warnings.extend(arg_warnings)

    return NmapConfigValidationResponse(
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
    "/scans", response_model=NmapScanStartResponse, status_code=status.HTTP_201_CREATED
)
def start_nmap_scan(
    payload: NmapScanStartRequest, db: Session = Depends(get_db)
) -> NmapScanStartResponse:
    """Start an Nmap scan for an authorized asset or campaign target.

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

    prepared, errors = validate_scan_request(
        campaign_target,
        payload.profile,
        payload.config,
        payload.authorization_acknowledged,
    )
    if prepared is None:
        raise api_error(422, "; ".join(errors))

    job = create_nmap_job(db, prepared, actor="api")
    db.refresh(job)
    return NmapScanStartResponse(
        scan_job_id=job.id,
        status=job.status,
        profile=job.profile,
        target=prepared.target,
        campaign_target_id=campaign_target.id,
        campaign_id=campaign_target.campaign_id,
        config=prepared.config,
        warnings=prepared.warnings,
        message="Nmap scan queued. Execution continues if you navigate away.",
    )


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


def _host_payload(host) -> NmapHostResponse:
    return NmapHostResponse(
        id=host.id,
        address=host.address,
        address_type=host.address_type,
        hostname=host.hostname,
        hostnames=json.loads(host.hostnames_json or "[]"),
        status=host.status,
        state_reason=host.state_reason,
        mac_address=host.mac_address,
        vendor=host.vendor,
        os_name=host.os_name,
        os_family=host.os_family,
        os_accuracy=host.os_accuracy,
        os_cpes=json.loads(host.os_cpe_json or "[]"),
    )


def _port_payload(port, host_address: str) -> NmapPortResponse:
    return NmapPortResponse(
        id=port.id,
        scan_host_id=port.scan_host_id,
        host_address=host_address,
        port=port.port,
        protocol=port.protocol,
        state=port.state,
        state_reason=port.state_reason,
        service_name=port.service_name,
        product=port.product,
        version=port.version,
        extra_info=port.extra_info,
        cpes=json.loads(port.cpe_json or "[]"),
        detection_method=port.detection_method,
        confidence=port.confidence,
    )


def _script_payload(script, host_address: str) -> NmapScriptResponse:
    return NmapScriptResponse(
        id=script.id,
        script_id=script.script_id,
        host_address=host_address,
        port=script.port,
        protocol=script.protocol,
        output=script.output,
        elements=json.loads(script.elements_json or "{}"),
        security_state=script.security_state,
        security_relevant=script.security_relevant,
    )


@router.get("/scans/{job_id}/results", response_model=NmapResultsResponse)
def get_nmap_results(
    job_id: UUID, db: Session = Depends(get_db)
) -> NmapResultsResponse:
    """Return the complete persisted result set for an Nmap scan job."""

    job = _load_job(db, job_id)
    hosts = fetch_hosts(db, job_id)
    address_by_host = {host.id: host.address for host in hosts}
    ports = fetch_ports(db, job_id)
    scripts = fetch_scripts(db, job_id)
    findings = fetch_findings(db, job_id)
    artifacts = fetch_artifacts(db, job_id)
    metadata = execution_metadata(job)

    return NmapResultsResponse(
        scan_job=ScanJobResponse.model_validate(job, from_attributes=True),
        execution=metadata,
        summary=metadata.get("summary", {}) or {},
        hosts=[_host_payload(host) for host in hosts],
        ports=[
            _port_payload(port, address_by_host.get(port.scan_host_id, ""))
            for port in ports
        ],
        scripts=[
            _script_payload(script, address_by_host.get(script.scan_host_id, ""))
            for script in scripts
        ],
        findings=[
            FindingResponse.model_validate(finding, from_attributes=True)
            for finding in findings
        ],
        artifacts=[
            NmapArtifactResponse.model_validate(artifact, from_attributes=True)
            for artifact in artifacts
        ],
    )


@router.get("/scans/{job_id}/hosts", response_model=List[NmapHostResponse])
def get_nmap_hosts(
    job_id: UUID, db: Session = Depends(get_db)
) -> List[NmapHostResponse]:
    """Return discovered hosts for an Nmap scan job."""

    _load_job(db, job_id)
    return [_host_payload(host) for host in fetch_hosts(db, job_id)]


@router.get("/scans/{job_id}/ports", response_model=List[NmapPortResponse])
def get_nmap_ports(
    job_id: UUID, db: Session = Depends(get_db)
) -> List[NmapPortResponse]:
    """Return discovered ports and service information for an Nmap scan job."""

    _load_job(db, job_id)
    hosts = fetch_hosts(db, job_id)
    address_by_host = {host.id: host.address for host in hosts}
    return [
        _port_payload(port, address_by_host.get(port.scan_host_id, ""))
        for port in fetch_ports(db, job_id)
    ]


@router.get("/scans/{job_id}/nse", response_model=List[NmapScriptResponse])
def get_nmap_nse(
    job_id: UUID, db: Session = Depends(get_db)
) -> List[NmapScriptResponse]:
    """Return raw NSE script results for an Nmap scan job."""

    _load_job(db, job_id)
    hosts = fetch_hosts(db, job_id)
    address_by_host = {host.id: host.address for host in hosts}
    return [
        _script_payload(script, address_by_host.get(script.scan_host_id, ""))
        for script in fetch_scripts(db, job_id)
    ]


@router.get("/scans/{job_id}/artifacts", response_model=List[NmapArtifactResponse])
def get_nmap_artifacts(
    job_id: UUID, db: Session = Depends(get_db)
) -> List[NmapArtifactResponse]:
    """Return raw artifact metadata (XML / execution log) for a scan job."""

    _load_job(db, job_id)
    return [
        NmapArtifactResponse.model_validate(artifact, from_attributes=True)
        for artifact in fetch_artifacts(db, job_id)
    ]


@router.get("/scans/{job_id}/artifacts/{artifact_id}")
def get_nmap_artifact_content(
    job_id: UUID,
    artifact_id: UUID,
    db: Session = Depends(get_db),
    max_bytes: int = Query(262144, ge=1024, le=4_194_304),
) -> PlainTextResponse:
    """Return the raw content of a stored artifact (bounded read)."""

    _load_job(db, job_id)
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


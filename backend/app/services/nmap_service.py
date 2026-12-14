"""Nmap scan orchestration.

Responsibilities:

* validate a scan request (authorization acknowledgement, target scope, config),
* create the persistent scan job (reusing the Phase 3 queue/outbox),
* execute the Nmap binary safely in the worker (timeout, cancellation, limits),
* persist raw artifacts and normalised observations,
* normalise evidence-backed findings without duplicating them across retries.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models.asset import Asset
from app.models.campaign import (
    AssessmentCampaign,
    AssessmentType,
    CampaignTarget,
)
from app.models.finding import Finding, FindingEvidence, VulnerabilityReference
from app.models.nmap import ScanArtifact, ScanHost, ScanPort, ScanScriptResult
from app.models.scan import ScanJob
from app.services import artifact_store
from app.services.finding_detections import record_detection
from app.services.nmap_findings import build_findings, classify_script_state
from app.services.nmap_parser import NmapRun, parse_nmap_xml
from app.services.nmap_executor import run_process
from app.services.nmap_profiles import (
    installed_nse_scripts,
    is_privileged,
    normalize_scan_config,
)
from app.services.queue_service import add_event, create_job, utcnow
from app.services.scanner_adapters import get_adapter
from app.services.target_scope import validate_nmap_target

ADHOC_CAMPAIGN_NAME = "Ad-hoc Nmap Scans"
MAX_STORED_EVIDENCE_CHARS = 8000


@dataclass
class PreparedScan:
    """A validated scan request ready to become a persistent job."""

    campaign_target: CampaignTarget
    profile: str
    config: Dict[str, Any]
    warnings: List[str] = field(default_factory=list)
    target: str = ""
    target_kind: str = "unknown"
    authorization_acknowledged: bool = False


@dataclass
class NmapExecutionOutcome:
    status: str  # completed | failed | cancelled
    error: Optional[str] = None
    exit_code: Optional[int] = None
    duration_seconds: float = 0.0
    timed_out: bool = False
    cancelled: bool = False
    warnings: List[str] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    xml_partial: bool = False
    stdout_tail: Optional[str] = None
    stderr_tail: Optional[str] = None


# ---------------------------------------------------------------------------
# Request validation / job creation
# ---------------------------------------------------------------------------


def resolve_campaign_target(
    db: Session,
    *,
    campaign_target_id: Optional[uuid.UUID] = None,
    asset_id: Optional[uuid.UUID] = None,
) -> Tuple[Optional[CampaignTarget], Optional[str]]:
    """Resolve the campaign target a scan belongs to.

    Scanning is always scoped to an existing asset/campaign target. When an asset
    is supplied without a campaign target, an ad-hoc campaign is created so that
    the scope relationship is still explicit and auditable.
    """

    if campaign_target_id is not None:
        target = db.get(CampaignTarget, campaign_target_id)
        if target is None:
            return None, "Campaign target not found"
        return target, None

    if asset_id is None:
        return None, "Either campaign_target_id or asset_id is required"

    asset = db.get(Asset, asset_id)
    if asset is None:
        return None, "Asset not found"

    existing = db.scalar(
        select(CampaignTarget)
        .where(CampaignTarget.asset_id == asset.id)
        .order_by(CampaignTarget.created_at.desc())
    )
    if existing is not None:
        return existing, None

    campaign = db.scalar(
        select(AssessmentCampaign).where(
            AssessmentCampaign.name == ADHOC_CAMPAIGN_NAME
        )
    )
    if campaign is None:
        campaign = AssessmentCampaign(
            name=ADHOC_CAMPAIGN_NAME,
            description=(
                "Automatically created container for single-asset Nmap scans. "
                "Targets are added when a scan is started for an asset directly."
            ),
            assessment_type=AssessmentType.HOST_NETWORK,
        )
        db.add(campaign)
        db.flush()

    target = CampaignTarget(
        campaign_id=campaign.id,
        asset_id=asset.id,
        title=asset.name,
        target=asset.identifier,
        position=0,
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    return target, None


def validate_scan_request(
    campaign_target: CampaignTarget,
    profile: str,
    raw_config: Optional[Dict[str, Any]],
    authorization_acknowledged: bool,
) -> Tuple[Optional[PreparedScan], List[str]]:
    """Validate authorization, target scope and scan configuration."""

    errors: List[str] = []

    if not authorization_acknowledged:
        errors.append(
            "Explicit authorization acknowledgement is required before scanning. "
            "Only scan systems you own or are authorized to test."
        )

    normalized, config_errors, warnings = normalize_scan_config(profile, raw_config)
    errors.extend(config_errors)

    scope = validate_nmap_target(campaign_target.target)
    if not scope.ok:
        errors.append(f"Target '{campaign_target.target}' rejected: {scope.error}")
    else:
        warnings.extend(scope.warnings)

    if errors:
        return None, errors

    return (
        PreparedScan(
            campaign_target=campaign_target,
            profile=normalized["profile"],
            config=normalized,
            warnings=warnings,
            target=scope.target,
            target_kind=scope.kind,
            authorization_acknowledged=authorization_acknowledged is True,
        ),
        [],
    )


def create_nmap_job(
    db: Session,
    prepared: PreparedScan,
    *,
    actor: str = "api",
) -> ScanJob:
    """Create a persistent Nmap scan job in the transactional outbox."""

    job = create_job(
        db,
        campaign_target_id=prepared.campaign_target.id,
        scanner_type="nmap",
        profile=prepared.profile,
        config=prepared.config,
    )
    # Only a validated explicit acknowledgement is ever persisted; a job is
    # never silently marked as authorized.
    if not prepared.authorization_acknowledged:
        raise ValueError(
            "Refusing to create a scan job without explicit authorization "
            "acknowledgement"
        )
    job.authorization_acknowledged = True
    job.authorized_at = utcnow()
    job.dispatch_state = "pending_dispatch"
    add_event(
        db,
        job.id,
        "nmap_scan_requested",
        (
            f"actor={actor} profile={prepared.profile} "
            f"target={prepared.target} kind={prepared.target_kind} "
            f"nse_profile={prepared.config.get('nse_profile') or 'none'}"
        ),
        commit=False,
    )
    for warning in prepared.warnings:
        add_event(db, job.id, "nmap_config_warning", warning, commit=False)
    db.commit()
    db.refresh(job)
    return job


# ---------------------------------------------------------------------------
# Persistence of observations and findings
# ---------------------------------------------------------------------------


def clear_observations(db: Session, job_id: uuid.UUID) -> None:
    """Remove observations for a job so a re-execution is idempotent.

    Artifacts are intentionally *not* cleared here: they are persisted after the
    observations by :func:`persist_artifacts`, which runs once per execution and
    re-writes its rows itself. Clearing them here would delete rows committed by
    an earlier step in the same session.
    """

    db.execute(delete(ScanHost).where(ScanHost.scan_job_id == job_id))
    db.flush()


def clear_artifacts(db: Session, job_id: uuid.UUID) -> None:
    """Remove artifact rows for a job (call before re-persisting them)."""

    db.execute(delete(ScanArtifact).where(ScanArtifact.scan_job_id == job_id))
    db.flush()


def _add_script(
    db: Session,
    job_id: uuid.UUID,
    host_row: ScanHost,
    port_row: Optional[ScanPort],
    script,
) -> None:
    state = classify_script_state(script)
    db.add(
        ScanScriptResult(
            scan_job_id=job_id,
            scan_host_id=host_row.id,
            scan_port_id=port_row.id if port_row is not None else None,
            script_id=script.script_id[:128],
            output=(script.output or "")[:20000] or None,
            elements_json=(
                json.dumps(script.elements, default=str)[:20000]
                if script.elements
                else None
            ),
            port=script.port,
            protocol=script.protocol,
            security_relevant=state in {"vulnerable", "likely"},
            security_state=state,
        )
    )


def persist_run(db: Session, job: ScanJob, run: NmapRun) -> Dict[str, Any]:
    """Persist parsed Nmap observations and evidence-backed findings."""

    clear_observations(db, job.id)

    counts: Dict[str, Any] = {
        "hosts": 0,
        "hosts_up": 0,
        "ports": 0,
        "open_ports": 0,
        "scripts": 0,
        "os_matches": 0,
        "findings_created": 0,
        "findings_deduplicated": 0,
    }

    campaign_id = job.campaign_target.campaign_id if job.campaign_target else None
    asset_id = job.campaign_target.asset_id if job.campaign_target else None

    for host in run.hosts:
        best_os = host.best_os
        host_row = ScanHost(
            scan_job_id=job.id,
            address=host.address[:128],
            address_type=(host.address_type or "ipv4")[:32],
            hostname=(host.hostnames[0][:255] if host.hostnames else None),
            hostnames_json=json.dumps(host.hostnames) if host.hostnames else None,
            status=(host.status or "unknown")[:32],
            state_reason=host.status_reason,
            mac_address=host.mac_address,
            vendor=host.vendor,
            os_name=(best_os.name[:255] if best_os and best_os.name else None),
            os_family=(best_os.family[:128] if best_os and best_os.family else None),
            os_accuracy=best_os.accuracy if best_os else None,
            os_cpe_json=json.dumps(best_os.cpes) if best_os and best_os.cpes else None,
            host_started_at=host.started_at,
            host_finished_at=host.finished_at,
        )
        db.add(host_row)
        db.flush()
        counts["hosts"] += 1
        if host.status == "up":
            counts["hosts_up"] += 1
        if best_os is not None:
            counts["os_matches"] += 1

        port_rows: Dict[Tuple[int, str], ScanPort] = {}
        for port in host.ports:
            key = (port.port, port.protocol or "tcp")
            if key in port_rows:
                continue
            service = port.service
            port_row = ScanPort(
                scan_job_id=job.id,
                scan_host_id=host_row.id,
                port=port.port,
                protocol=(port.protocol or "tcp")[:16],
                state=(port.state or "unknown")[:32],
                state_reason=port.reason,
                service_name=(service.name[:128] if service and service.name else None),
                product=(service.product[:255] if service and service.product else None),
                version=(service.version[:255] if service and service.version else None),
                extra_info=(
                    service.extra_info[:512] if service and service.extra_info else None
                ),
                cpe_json=(
                    json.dumps(service.cpes) if service and service.cpes else None
                ),
                detection_method=(
                    service.detection_method[:64]
                    if service and service.detection_method
                    else None
                ),
                confidence=service.confidence if service else None,
            )
            db.add(port_row)
            db.flush()
            port_rows[key] = port_row
            counts["ports"] += 1
            if (port.state or "").lower() == "open":
                counts["open_ports"] += 1
            for script in port.scripts:
                _add_script(db, job.id, host_row, port_row, script)
                counts["scripts"] += 1

        for script in host.scripts:
            _add_script(db, job.id, host_row, None, script)
            counts["scripts"] += 1

    for finding_data in build_findings(run):
        upsert_outcome = upsert_finding(
            db,
            job,
            finding_data,
            campaign_id=campaign_id,
            asset_id=asset_id,
        )
        if upsert_outcome == "created":
            counts["findings_created"] += 1
        else:
            counts["findings_deduplicated"] += 1

    db.commit()
    return counts


def upsert_finding(
    db: Session,
    job: ScanJob,
    data: Dict[str, Any],
    *,
    campaign_id: Optional[uuid.UUID],
    asset_id: Optional[uuid.UUID],
) -> str:
    """Create a finding, or refresh an existing one from a previous scan/retry."""

    now = utcnow()
    evidence = (data.get("evidence") or "")[:MAX_STORED_EVIDENCE_CHARS]
    existing = db.scalar(
        select(Finding).where(
            Finding.campaign_target_id == job.campaign_target_id,
            Finding.detection_source == "nmap",
            Finding.scanner_finding_id == data["key"],
        )
    )
    if existing is not None:
        existing.last_detected = now
        # Global first-seen is preserved; this scan is recorded as a detector.
        existing.first_detected = existing.first_detected or now
        existing.severity = data["severity"]
        existing.evidence = evidence
        existing.description = data.get("description") or existing.description
        existing.remediation = data.get("remediation") or existing.remediation
        if data.get("cve_id"):
            existing.cve_id = data["cve_id"]
        if data.get("cwe_id"):
            existing.cwe_id = data["cwe_id"]
        db.flush()
        record_detection(
            db,
            finding=existing,
            scan_job_id=job.id,
            campaign_target_id=job.campaign_target_id,
            detection_source="nmap",
            scanner_finding_id=data["key"],
            detected_at=now,
        )
        return "updated"

    finding = Finding(
        campaign_id=campaign_id,
        campaign_target_id=job.campaign_target_id,
        scan_job_id=job.id,
        asset_id=asset_id,
        title=(data.get("title") or "Nmap finding")[:500],
        description=data.get("description"),
        severity=data["severity"],
        cvss_score=None,
        cve_id=data.get("cve_id"),
        cwe_id=data.get("cwe_id"),
        affected_asset=data.get("affected_asset"),
        affected_service=data.get("affected_service"),
        port=data.get("port"),
        protocol=data.get("protocol"),
        detection_source="nmap",
        scanner_finding_id=data["key"],
        evidence=evidence,
        remediation=data.get("remediation"),
        verification_status="unverified",
        first_detected=now,
        last_detected=now,
    )
    db.add(finding)
    db.flush()
    db.add(
        FindingEvidence(
            finding_id=finding.id,
            evidence_type="nse_output",
            content=evidence,
            file_size_bytes=len(evidence.encode("utf-8")),
        )
    )
    for reference in data.get("references") or []:
        db.add(
            VulnerabilityReference(
                finding_id=finding.id,
                source=reference.get("source") or "Nmap NSE",
                url=reference.get("url"),
                reference_id=reference.get("reference_id"),
                description=reference.get("description"),
            )
        )
    db.flush()
    record_detection(
        db,
        finding=finding,
        scan_job_id=job.id,
        campaign_target_id=job.campaign_target_id,
        detection_source="nmap",
        scanner_finding_id=data["key"],
        detected_at=now,
    )
    return "created"


# ---------------------------------------------------------------------------
# Execution (called from the Celery worker)
# ---------------------------------------------------------------------------


def _tail(data: bytes, limit: int = 2000) -> str:
    return data[-limit:].decode("utf-8", errors="replace") if data else ""


def execute_nmap_job(
    db: Session,
    job: ScanJob,
    target: str,
    config: Dict[str, Any],
    *,
    cancel_check=None,
    heartbeat=None,
    actor: str = "worker",
) -> NmapExecutionOutcome:
    """Run Nmap for a persistent job and persist every result it produced."""

    campaign_target = job.campaign_target
    if campaign_target is None:
        return NmapExecutionOutcome(
            status="failed", error="Scan job has no campaign target"
        )

    # Defense in depth: re-validate everything immediately before execution.
    prepared, errors = validate_scan_request(
        campaign_target,
        str(config.get("profile") or job.profile),
        config,
        bool(job.authorization_acknowledged),
    )
    if prepared is None:
        return NmapExecutionOutcome(
            status="failed", error="; ".join(errors) or "Invalid scan request"
        )

    adapter = get_adapter("nmap")
    if adapter is None:  # pragma: no cover - defensive
        return NmapExecutionOutcome(status="failed", error="Nmap adapter unavailable")

    health = adapter.health_check()
    if not health.ok:
        return NmapExecutionOutcome(
            status="failed", error=f"Nmap health check failed: {health.message}"
        )

    xml_path = artifact_store.job_xml_path(job.id)
    scan_config = {**prepared.config, "xml_output_path": xml_path}
    try:
        command = adapter.build_command(prepared.target, scan_config)
    except ValueError as exc:
        return NmapExecutionOutcome(status="failed", error=str(exc))

    timeout = min(int(command.timeout_seconds), int(settings.SCAN_TIMEOUT_SECONDS))
    job.scanner_version = health.version
    job.execution_metadata_json = json.dumps(
        {
            "profile": prepared.profile,
            "target": prepared.target,
            "target_kind": prepared.target_kind,
            "argv": command.argv,
            "timeout_seconds": timeout,
            "privileged": is_privileged(),
            "nse_script_count": len(installed_nse_scripts()),
            "warnings": list(command.warnings),
        }
    )
    db.commit()

    add_event(
        db,
        job.id,
        "nmap_execution_started",
        f"profile={prepared.profile} target={prepared.target} timeout={timeout}s",
    )
    for warning in command.warnings:
        add_event(db, job.id, "nmap_execution_warning", warning)

    result = run_process(
        command.argv,
        timeout_seconds=timeout,
        output_limit_bytes=int(settings.NMAP_MAX_OUTPUT_BYTES),
        cancel_check=cancel_check,
        heartbeat=heartbeat,
    )

    # --- read raw XML output ---------------------------------------------
    xml_bytes = b""
    xml_truncated = False
    if os.path.isfile(xml_path):
        try:
            size = os.path.getsize(xml_path)
            with open(xml_path, "rb") as handle:
                xml_bytes = handle.read(int(settings.NMAP_MAX_OUTPUT_BYTES))
            xml_truncated = size > len(xml_bytes)
        except OSError as exc:  # pragma: no cover - disk failure path
            add_event(db, job.id, "nmap_artifact_warning", f"XML read failed: {exc}")

    # --- parse + persist observations (even for partial/failed scans) -----
    # persist_run clears prior host/port observation rows; artifacts are
    # persisted afterwards so they are never wiped by that clear.
    run = parse_nmap_xml(xml_bytes)
    if run.parse_error:
        add_event(db, job.id, "nmap_parse_warning", run.parse_error)
    summary = persist_run(db, job, run)
    summary.update(
        {
            "exit_code": result.exit_code,
            "duration_seconds": round(result.duration_seconds, 3),
            "timed_out": result.timed_out,
            "cancelled": result.cancelled,
            "xml_partial": run.partial,
            "stderr_tail": _tail(result.stderr, 1200),
        }
    )

    # --- persist artifacts (log + raw XML) -------------------------------
    xml_artifact = persist_artifacts(db, job, command, result, xml_path, xml_truncated)
    if xml_truncated:
        summary["xml_truncated"] = True
    if result.truncated:
        summary["output_truncated"] = True
    metadata = json.loads(job.execution_metadata_json or "{}")
    metadata["summary"] = summary
    job.execution_metadata_json = json.dumps(metadata)
    db.commit()

    add_event(
        db,
        job.id,
        "nmap_results_persisted",
        (
            f"hosts={summary['hosts']} open_ports={summary['open_ports']} "
            f"scripts={summary['scripts']} "
            f"findings_created={summary['findings_created']} "
            f"findings_deduplicated={summary['findings_deduplicated']}"
        ),
    )

    # --- classify outcome ------------------------------------------------
    outcome = NmapExecutionOutcome(
        status="completed",
        exit_code=result.exit_code,
        duration_seconds=result.duration_seconds,
        timed_out=result.timed_out,
        cancelled=result.cancelled,
        warnings=list(command.warnings),
        summary=summary,
        xml_partial=run.partial,
        stdout_tail=_tail(result.stdout),
        stderr_tail=_tail(result.stderr),
    )

    if result.cancelled:
        outcome.status = "cancelled"
        outcome.error = "Scan cancelled by user request"
    elif result.timed_out:
        outcome.status = "failed"
        outcome.error = f"Nmap scan exceeded the {timeout}s timeout and was terminated"
    elif result.error:
        outcome.status = "failed"
        outcome.error = result.error
    elif result.exit_code not in (0, None):
        detail = _tail(result.stderr) or _tail(result.stdout)
        outcome.status = "failed"
        outcome.error = f"Nmap exited with code {result.exit_code}: {detail}".strip()
    elif not xml_bytes:
        outcome.status = "failed"
        outcome.error = "Nmap produced no XML output"
    return outcome



# ---------------------------------------------------------------------------
# Artifact persistence (log + raw XML), after observations are stored
# ---------------------------------------------------------------------------


def persist_artifacts(
    db: Session,
    job: ScanJob,
    command,
    result,
    xml_path: str,
    xml_truncated: bool,
) -> Dict[str, Any]:
    """Persist the execution log and raw XML artifacts for a job.

    Must be called *after* :func:`persist_run` so its rows are not wiped by the
    observation clear. Returns the recorded XML artifact metadata (or None).
    """

    clear_artifacts(db, job.id)

    # --- execution log (argv + stdout + stderr) --------------------------
    log_payload = (
        "argv: " + json.dumps(command.argv) + "\n\n"
        "--- STDOUT ---\n"
        + result.stdout.decode("utf-8", errors="replace")
        + "\n--- STDERR ---\n"
        + result.stderr.decode("utf-8", errors="replace")
    )
    try:
        log_artifact = artifact_store.write_bytes(
            os.path.join(os.path.dirname(xml_path), "nmap.log"),
            log_payload.encode("utf-8", errors="replace"),
            content_type="text/plain",
            limit=int(settings.NMAP_MAX_OUTPUT_BYTES),
        )
        db.add(
            ScanArtifact(
                scan_job_id=job.id,
                kind=artifact_store.ARTIFACT_KIND_NMAP_LOG,
                file_path=log_artifact.path,
                file_name=log_artifact.file_name,
                content_type="text/plain",
                checksum=log_artifact.checksum,
                size_bytes=log_artifact.size_bytes,
                truncated=log_artifact.truncated,
            )
        )
    except OSError as exc:  # pragma: no cover - disk failure path
        add_event(db, job.id, "nmap_artifact_warning", f"Log artifact failed: {exc}")

    # --- raw XML ---------------------------------------------------------
    recorded: Dict[str, Any] = {}
    if os.path.isfile(xml_path):
        try:
            artifact = artifact_store.record_file(
                xml_path, content_type="application/xml", truncated=xml_truncated
            )
            job.raw_output_path = artifact.path
            job.raw_output_checksum = artifact.checksum
            job.raw_output_size_bytes = artifact.size_bytes
            db.add(
                ScanArtifact(
                    scan_job_id=job.id,
                    kind=artifact_store.ARTIFACT_KIND_NMAP_XML,
                    file_path=artifact.path,
                    file_name=artifact.file_name,
                    content_type="application/xml",
                    checksum=artifact.checksum,
                    size_bytes=artifact.size_bytes,
                    truncated=xml_truncated,
                )
            )
            recorded = {
                "path": artifact.path,
                "checksum": artifact.checksum,
                "size_bytes": artifact.size_bytes,
            }
        except OSError as exc:  # pragma: no cover - disk failure path
            add_event(db, job.id, "nmap_artifact_warning", f"XML artifact failed: {exc}")
    db.flush()
    return recorded


# ---------------------------------------------------------------------------
# Read helpers used by the API
# ---------------------------------------------------------------------------


def fetch_hosts(db: Session, job_id: uuid.UUID) -> List[ScanHost]:
    return list(
        db.scalars(
            select(ScanHost)
            .where(ScanHost.scan_job_id == job_id)
            .order_by(ScanHost.address)
        )
    )


def fetch_ports(db: Session, job_id: uuid.UUID) -> List[ScanPort]:
    return list(
        db.scalars(
            select(ScanPort)
            .where(ScanPort.scan_job_id == job_id)
            .order_by(ScanPort.scan_host_id, ScanPort.port)
        )
    )


def fetch_scripts(db: Session, job_id: uuid.UUID) -> List[ScanScriptResult]:
    return list(
        db.scalars(
            select(ScanScriptResult)
            .where(ScanScriptResult.scan_job_id == job_id)
            .order_by(ScanScriptResult.script_id)
        )
    )


def fetch_artifacts(db: Session, job_id: uuid.UUID) -> List[ScanArtifact]:
    return list(
        db.scalars(
            select(ScanArtifact)
            .where(ScanArtifact.scan_job_id == job_id)
            .order_by(ScanArtifact.created_at)
        )
    )


def fetch_findings(db: Session, job_id: uuid.UUID) -> List[Finding]:
    return list(
        db.scalars(
            select(Finding)
            .where(Finding.scan_job_id == job_id)
            .order_by(Finding.severity, Finding.title)
        )
    )


def execution_metadata(job: ScanJob) -> Dict[str, Any]:
    try:
        return json.loads(job.execution_metadata_json or "{}")
    except json.JSONDecodeError:  # pragma: no cover - corrupted metadata
        return {}

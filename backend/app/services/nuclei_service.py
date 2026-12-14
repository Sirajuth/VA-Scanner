"""Nuclei scan orchestration.

Responsibilities (mirroring the Phase 4 Nmap service):

* validate a scan request (authorization acknowledgement, target scope, config),
* create the persistent scan job (reusing the Phase 3 queue/outbox),
* execute the Nuclei binary safely in the worker (timeout, cancellation, limits),
* persist raw JSONL/log artifacts and normalised findings,
* deduplicate findings across retries and repeated scans.
"""

from __future__ import annotations

import json
import os
import subprocess
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models.asset import Asset
from app.models.campaign import (
    AssessmentCampaign,
    AssessmentType,
    CampaignTarget,
)
from app.models.finding import Finding, FindingEvidence, VulnerabilityReference
from app.models.nmap import ScanArtifact
from app.models.scan import ScanJob
from app.services import artifact_store
from app.services.finding_detections import record_detection
from app.services.nmap_executor import run_process
from app.services.nuclei_findings import build_findings
from app.services.nuclei_parser import NucleiRun, parse_nuclei_jsonl
from app.services.nuclei_profiles import (
    normalize_nuclei_config,
    template_dir_is_configured,
)
from app.services.nmap_service import resolve_campaign_target
from app.services.queue_service import add_event, create_job, utcnow
from app.services.scanner_adapters import get_adapter
from app.services.target_scope import validate_web_scan_target

ADHOC_CAMPAIGN_NAME = "Ad-hoc Nuclei Scans"
MAX_STORED_EVIDENCE_CHARS = 8000


@dataclass
class NucleiPreparedScan:
    """A validated Nuclei scan request ready to become a persistent job."""

    campaign_target: CampaignTarget
    profile: str
    config: Dict[str, Any]
    warnings: List[str] = field(default_factory=list)
    target: str = ""
    target_kind: str = "unknown"
    authorization_acknowledged: bool = False


@dataclass
class NucleiExecutionOutcome:
    status: str  # completed | failed | cancelled
    error: Optional[str] = None
    exit_code: Optional[int] = None
    duration_seconds: float = 0.0
    timed_out: bool = False
    cancelled: bool = False
    warnings: List[str] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    stdout_tail: Optional[str] = None
    stderr_tail: Optional[str] = None


# ---------------------------------------------------------------------------
# Request validation / job creation
# ---------------------------------------------------------------------------


def validate_nuclei_scan_request(
    campaign_target: CampaignTarget,
    profile: str,
    raw_config: Optional[Dict[str, Any]],
    authorization_acknowledged: bool,
) -> Tuple[Optional[NucleiPreparedScan], List[str]]:
    """Validate authorization, target scope and Nuclei configuration."""

    errors: List[str] = []

    if not authorization_acknowledged:
        errors.append(
            "Explicit authorization acknowledgement is required before scanning. "
            "Only scan systems you own or are authorized to test."
        )

    normalized, config_errors, warnings = normalize_nuclei_config(profile, raw_config)
    errors.extend(config_errors)

    # HTTP-aware target validation: keeps the full URL (scheme/host/port/path)
    # for a web target instead of the Nmap hostname normalisation, while
    # applying the same injection and host checks.
    scope = validate_web_scan_target(campaign_target.target)
    if not scope.ok:
        errors.append(f"Target '{campaign_target.target}' rejected: {scope.error}")
    else:
        warnings.extend(scope.warnings)

    if errors:
        return None, errors

    return (
        NucleiPreparedScan(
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


def create_nuclei_job(
    db: Session,
    prepared: NucleiPreparedScan,
    *,
    actor: str = "api",
) -> ScanJob:
    """Create a persistent Nuclei scan job in the transactional outbox."""

    job = create_job(
        db,
        campaign_target_id=prepared.campaign_target.id,
        scanner_type="nuclei",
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
        "nuclei_scan_requested",
        (
            f"actor={actor} profile={prepared.profile} "
            f"target={prepared.target} kind={prepared.target_kind} "
            f"severities={','.join(prepared.config.get('severities') or [])} "
            f"template_ids={len(prepared.config.get('template_ids') or [])}"
        ),
        commit=False,
    )
    for warning in prepared.warnings:
        add_event(db, job.id, "nuclei_config_warning", warning, commit=False)
    db.commit()
    db.refresh(job)
    return job


# ---------------------------------------------------------------------------
# Persistence of findings and artifacts
# ---------------------------------------------------------------------------


def upsert_nuclei_finding(
    db: Session,
    job: ScanJob,
    data: Dict[str, Any],
    *,
    campaign_id: Optional[uuid.UUID],
    asset_id: Optional[uuid.UUID],
) -> str:
    """Create or refresh a Nuclei finding (deduplicated by stable key)."""

    now = utcnow()
    evidence = (data.get("evidence") or "")[:MAX_STORED_EVIDENCE_CHARS]
    # The Finding.severity column is a Postgres enum whose canonical value for
    # the lowest tier is "informational". Nuclei emits "info"; map it here at
    # the persistence boundary so stored severities always match the enum.
    severity = "informational" if data.get("severity") == "info" else data.get("severity")
    existing = db.scalar(
        select(Finding).where(
            Finding.campaign_target_id == job.campaign_target_id,
            Finding.detection_source == "nuclei",
            Finding.scanner_finding_id == data["key"],
        )
    )
    if existing is not None:
        existing.last_detected = now
        # Keep the global first-seen; record that THIS scan detected it too.
        existing.first_detected = existing.first_detected or now
        existing.severity = severity
        existing.evidence = evidence
        existing.description = data.get("description") or existing.description
        existing.title = data.get("title") or existing.title
        if data.get("cvss_score") is not None:
            existing.cvss_score = data["cvss_score"]
        if data.get("cve_id"):
            existing.cve_id = data["cve_id"]
        if data.get("cwe_id"):
            existing.cwe_id = data["cwe_id"]
        if data.get("url"):
            existing.url = data["url"]
        db.flush()
        record_detection(
            db,
            finding=existing,
            scan_job_id=job.id,
            campaign_target_id=job.campaign_target_id,
            detection_source="nuclei",
            scanner_finding_id=data["key"],
            detected_at=now,
        )
        return "updated"

    finding = Finding(
        campaign_id=campaign_id,
        campaign_target_id=job.campaign_target_id,
        scan_job_id=job.id,
        asset_id=asset_id,
        title=data.get("title") or "Nuclei finding",
        description=data.get("description"),
        severity=severity,
        cvss_score=data.get("cvss_score"),
        cve_id=data.get("cve_id"),
        cwe_id=data.get("cwe_id"),
        affected_asset=data.get("affected_asset"),
        affected_service=data.get("affected_service"),
        port=data.get("port"),
        protocol=data.get("protocol"),
        url=data.get("url"),
        parameter=data.get("parameter"),
        detection_source="nuclei",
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
            evidence_type="nuclei_match",
            content=evidence,
            file_size_bytes=len(evidence.encode("utf-8")),
        )
    )
    raw = data.get("raw_evidence")
    if raw:
        db.add(
            FindingEvidence(
                finding_id=finding.id,
                evidence_type="nuclei_jsonl_record",
                content=raw,
                file_size_bytes=len(raw.encode("utf-8")),
            )
        )
    for reference in data.get("references") or []:
        db.add(
            VulnerabilityReference(
                finding_id=finding.id,
                source=reference.get("source") or "Nuclei template",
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
        detection_source="nuclei",
        scanner_finding_id=data["key"],
        detected_at=now,
    )
    return "created"


def persist_run(
    db: Session,
    job: ScanJob,
    run: NucleiRun,
    target: str,
) -> Dict[str, Any]:
    """Persist normalised Nuclei findings, deduplicating across retries."""

    counts: Dict[str, Any] = {
        "matches": run.parsed_lines,
        "malformed_lines": run.malformed_lines,
        "findings_created": 0,
        "findings_deduplicated": 0,
    }

    campaign_id = job.campaign_target.campaign_id if job.campaign_target else None
    asset_id = job.campaign_target.asset_id if job.campaign_target else None

    for finding_data in build_findings(run, target):
        outcome = upsert_nuclei_finding(
            db,
            job,
            finding_data,
            campaign_id=campaign_id,
            asset_id=asset_id,
        )
        if outcome == "created":
            counts["findings_created"] += 1
        else:
            counts["findings_deduplicated"] += 1

    return counts


def persist_artifacts(
    db: Session,
    job: ScanJob,
    command,
    result,
    jsonl_path: str,
    jsonl_truncated: bool,
) -> Dict[str, Any]:
    """Persist the execution log and raw JSONL artifacts for a Nuclei job."""

    existing = db.scalars(
        select(ScanArtifact).where(ScanArtifact.scan_job_id == job.id)
    ).all()
    for row in existing:
        db.delete(row)
    db.flush()

    log_payload = (
        "argv: " + json.dumps(command.argv) + "\n\n"
        "--- STDOUT ---\n"
        + result.stdout.decode("utf-8", errors="replace")
        + "\n--- STDERR ---\n"
        + result.stderr.decode("utf-8", errors="replace")
    )
    try:
        log_artifact = artifact_store.write_bytes(
            os.path.join(os.path.dirname(jsonl_path), "nuclei.log"),
            log_payload.encode("utf-8", errors="replace"),
            content_type="text/plain",
            limit=int(settings.NUCLEI_MAX_OUTPUT_BYTES),
        )
        db.add(
            ScanArtifact(
                scan_job_id=job.id,
                kind=artifact_store.ARTIFACT_KIND_NUCLEI_LOG,
                file_path=log_artifact.path,
                file_name=log_artifact.file_name,
                content_type="text/plain",
                checksum=log_artifact.checksum,
                size_bytes=log_artifact.size_bytes,
                truncated=log_artifact.truncated,
            )
        )
    except OSError as exc:  # pragma: no cover - disk failure path
        add_event(db, job.id, "nuclei_artifact_warning", f"Log artifact failed: {exc}")

    recorded: Dict[str, Any] = {}
    if os.path.isfile(jsonl_path):
        try:
            artifact = artifact_store.record_file(
                jsonl_path,
                content_type="application/x-ndjson",
                truncated=jsonl_truncated,
            )
            job.raw_output_path = artifact.path
            job.raw_output_checksum = artifact.checksum
            job.raw_output_size_bytes = artifact.size_bytes
            db.add(
                ScanArtifact(
                    scan_job_id=job.id,
                    kind=artifact_store.ARTIFACT_KIND_NUCLEI_JSONL,
                    file_path=artifact.path,
                    file_name=artifact.file_name,
                    content_type="application/x-ndjson",
                    checksum=artifact.checksum,
                    size_bytes=artifact.size_bytes,
                    truncated=jsonl_truncated,
                )
            )
            recorded = {
                "path": artifact.path,
                "checksum": artifact.checksum,
                "size_bytes": artifact.size_bytes,
            }
        except OSError as exc:  # pragma: no cover - disk failure path
            add_event(db, job.id, "nuclei_artifact_warning", f"JSONL artifact failed: {exc}")
    db.flush()
    return recorded


# ---------------------------------------------------------------------------
# Execution (called from the Celery worker)
# ---------------------------------------------------------------------------


def _tail(data: bytes, limit: int = 2000) -> str:
    return data[-limit:].decode("utf-8", errors="replace") if data else ""


_REDACTED = "<redacted-template-id>"


def _redact_argv(argv: List[str], template_ids: List[str]) -> List[str]:
    """Replace secret-like template IDs in a persisted argument list."""

    sensitive = {tid for tid in template_ids if tid}
    return [_REDACTED if arg in sensitive else arg for arg in argv]


def count_selected_templates(argv: List[str], *, timeout_seconds: int = 120) -> Optional[int]:
    """Count templates Nuclei would load for ``argv`` (``nuclei -tl``).

    This turns an otherwise opaque "0 findings" into auditable coverage: it
    proves how many templates were selected by the effective filters. It is
    best-effort -- a missing binary or a listing timeout returns ``None`` and
    never fails the scan.
    """

    if not argv or os.environ.get("VA_SKIP_TEMPLATE_COUNT"):
        return None
    list_argv = list(argv) + ["-tl"]
    # Drop the output/format flags that do not apply to a template listing.
    for flag in ("-jsonl", "-o", "-silent"):
        while flag in list_argv:
            idx = list_argv.index(flag)
            del list_argv[idx : idx + 2 if flag in ("-o",) else idx + 1]
    try:
        proc = subprocess.run(
            list_argv,
            capture_output=True,
            timeout=timeout_seconds,
            shell=False,
            text=True,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return sum(1 for line in proc.stdout.splitlines() if line.strip())


def classify_coverage(
    *,
    selected_templates: Optional[int],
    exit_code: Optional[int],
    timed_out: bool,
    cancelled: bool,
    matches: int,
) -> str:
    """Label a run as ``findings``, ``clean`` or ``unverified``.

    A zero-match run is only "clean" (a successful scan with no matches) when
    the process really executed a known, non-empty template set and finished
    normally. Otherwise the absence of findings is unproven and must not be
    read as "nothing is wrong with the target".
    """

    if matches:
        return "findings"
    if cancelled or timed_out or (exit_code not in (0, None)):
        return "unverified"
    if not selected_templates:
        return "unverified"
    return "clean"


# ---------------------------------------------------------------------------
# Read helpers used by the API
# ---------------------------------------------------------------------------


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


def execute_nuclei_job(
    db: Session,
    job: ScanJob,
    target: str,
    config: Dict[str, Any],
    *,
    cancel_check=None,
    heartbeat=None,
) -> NucleiExecutionOutcome:
    """Run Nuclei for a persistent job and persist every result it produced."""

    campaign_target = job.campaign_target
    if campaign_target is None:
        return NucleiExecutionOutcome(
            status="failed", error="Scan job has no campaign target"
        )

    # Defense in depth: re-validate immediately before execution.
    prepared, errors = validate_nuclei_scan_request(
        campaign_target,
        str(config.get("profile") or job.profile),
        config,
        bool(job.authorization_acknowledged),
    )
    if prepared is None:
        return NucleiExecutionOutcome(
            status="failed", error="; ".join(errors) or "Invalid scan request"
        )

    adapter = get_adapter("nuclei")
    if adapter is None:  # pragma: no cover - defensive
        return NucleiExecutionOutcome(status="failed", error="Nuclei adapter unavailable")

    health = adapter.health_check()
    if not health.ok:
        return NucleiExecutionOutcome(
            status="failed", error=f"Nuclei health check failed: {health.message}"
        )

    if not template_dir_is_configured():
        return NucleiExecutionOutcome(
            status="failed",
            error=(
                f"Nuclei template directory '{settings.NUCLEI_TEMPLATE_DIR}' is not "
                "available in the scanner worker"
            ),
        )

    jsonl_path = artifact_store.job_jsonl_path(job.id)
    scan_config = {**prepared.config, "jsonl_output_path": jsonl_path}
    try:
        command = adapter.build_command(prepared.target, scan_config)
    except ValueError as exc:
        return NucleiExecutionOutcome(status="failed", error=str(exc))

    timeout = min(int(command.timeout_seconds), int(settings.SCAN_TIMEOUT_SECONDS))
    selected_templates = count_selected_templates(command.argv)
    # Persisted argv is evidence, but a template ID may itself name a secret
    # (e.g. "gitlab-personal-access-token"). Redact those exact values.
    redacted_argv = _redact_argv(command.argv, command.config.get("template_ids") or [])
    job.scanner_version = health.version
    job.execution_metadata_json = json.dumps(
        {
            "profile": prepared.profile,
            "target": prepared.target,
            "target_kind": prepared.target_kind,
            "argv": redacted_argv,
            # Effective filters, copied from the command's normalised config so
            # the evidence shows what actually ran (not what was requested).
            "filters": {
                "severities": command.config.get("severities"),
                "template_tags": command.config.get("template_tags"),
                "template_ids": command.config.get("template_ids"),
                "excluded_template_ids": command.config.get("excluded_template_ids"),
                "rate_limit": command.config.get("rate_limit"),
                "concurrency": command.config.get("concurrency"),
                "request_timeout_seconds": command.config.get("request_timeout_seconds"),
                "retries": command.config.get("retries"),
            },
            "selected_templates": selected_templates,
            "timeout_seconds": timeout,
            "template_dir": settings.NUCLEI_TEMPLATE_DIR,
            "warnings": list(command.warnings),
        }
    )
    db.commit()

    add_event(
        db,
        job.id,
        "nuclei_execution_started",
        f"profile={prepared.profile} target={prepared.target} timeout={timeout}s",
    )
    for warning in command.warnings:
        add_event(db, job.id, "nuclei_execution_warning", warning)

    # Nuclei writes JSONL directly to ``jsonl_path`` via ``-o``; run_process
    # captures stdout/stderr (bounded) and enforces timeout + cancellation.
    result = run_process(
        command.argv,
        timeout_seconds=timeout,
        output_limit_bytes=int(settings.NUCLEI_MAX_OUTPUT_BYTES),
        cancel_check=cancel_check,
        heartbeat=heartbeat,
    )

    # --- read raw JSONL output -------------------------------------------
    jsonl_bytes = b""
    jsonl_truncated = False
    if os.path.isfile(jsonl_path):
        try:
            size = os.path.getsize(jsonl_path)
            with open(jsonl_path, "rb") as handle:
                jsonl_bytes = handle.read(int(settings.NUCLEI_MAX_OUTPUT_BYTES))
            jsonl_truncated = size > len(jsonl_bytes)
        except OSError as exc:  # pragma: no cover - disk failure path
            add_event(db, job.id, "nuclei_artifact_warning", f"JSONL read failed: {exc}")

    # --- parse + persist findings (even for partial/failed scans) ---------
    run = parse_nuclei_jsonl(jsonl_bytes)
    for parse_error in run.parse_errors:
        add_event(db, job.id, "nuclei_parse_warning", parse_error)
    summary = persist_run(db, job, run, prepared.target)
    summary.update(
        {
            "exit_code": result.exit_code,
            "duration_seconds": round(result.duration_seconds, 3),
            "timed_out": result.timed_out,
            "cancelled": result.cancelled,
            "output_truncated": result.truncated,
            "selected_templates": selected_templates,
            "stderr_tail": _tail(result.stderr, 1200),
        }
    )
    summary["coverage"] = classify_coverage(
        selected_templates=selected_templates,
        exit_code=result.exit_code,
        timed_out=result.timed_out,
        cancelled=result.cancelled,
        matches=summary["matches"],
    )

    # --- persist artifacts (log + raw JSONL) -----------------------------
    persist_artifacts(db, job, command, result, jsonl_path, jsonl_truncated)
    metadata = json.loads(job.execution_metadata_json or "{}")
    metadata["summary"] = summary
    job.execution_metadata_json = json.dumps(metadata)
    db.commit()

    add_event(
        db,
        job.id,
        "nuclei_results_persisted",
        (
            f"matches={summary['matches']} malformed={summary['malformed_lines']} "
            f"findings_created={summary['findings_created']} "
            f"findings_deduplicated={summary['findings_deduplicated']} "
            f"selected_templates={selected_templates} coverage={summary['coverage']}"
        ),
    )

    outcome = NucleiExecutionOutcome(
        status="completed",
        exit_code=result.exit_code,
        duration_seconds=result.duration_seconds,
        timed_out=result.timed_out,
        cancelled=result.cancelled,
        warnings=list(command.warnings),
        summary=summary,
        stdout_tail=_tail(result.stdout),
        stderr_tail=_tail(result.stderr),
    )

    if result.cancelled:
        outcome.status = "cancelled"
        outcome.error = "Scan cancelled by user request"
    elif result.timed_out:
        outcome.status = "failed"
        outcome.error = f"Nuclei scan exceeded the {timeout}s timeout and was terminated"
    elif result.error:
        outcome.status = "failed"
        outcome.error = result.error
    elif result.exit_code not in (0, None):
        # Non-zero exit indicates a Nuclei error. An empty JSONL with exit 0 is a
        # legitimate "no findings on this target" outcome, not a failure.
        outcome.status = "failed"
        outcome.error = (
            f"Nuclei exited with code {result.exit_code}: "
            f"{_tail(result.stderr, 500) or _tail(result.stdout, 500)}".strip()
        )
    return outcome

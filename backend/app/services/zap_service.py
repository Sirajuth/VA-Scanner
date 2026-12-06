"""OWASP ZAP scan orchestration (Phase 6).

Responsibilities (mirroring the Phase 4 Nmap / Phase 5 Nuclei services):

* validate a scan request (authorization acknowledgement, active-scan gate,
  URL scope, configuration),
* create the persistent scan job (reusing the Phase 3 queue/outbox),
* execute ZAP in the worker through its JSON API (spider, AJAX Spider,
  passive scan, controlled active scan) with session isolation,
* persist raw alert artifacts and normalised findings,
* deduplicate findings across retries and repeated scans.

ZAP runs as a dedicated Docker service; the worker never shells out to a ZAP
binary and never accepts raw ZAP API component/action names from user input.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models.finding import Finding, FindingEvidence, VulnerabilityReference
from app.models.nmap import ScanArtifact
from app.models.scan import ScanJob
from app.services import artifact_store
from app.services.nmap_service import resolve_campaign_target
from app.services.queue_service import add_event, create_job, utcnow
from app.services.zap_client import ZapClient, ZapError
from app.services.zap_findings import build_findings
from app.services.zap_parser import parse_zap_alerts
from app.services.zap_profiles import (
    ACTIVE_POLICY,
    BLOCKED_ACTIVE_SCANNER_IDS,
    PROFILE_DEFAULTS,
    SCAN_PROFILES,
    blocked_active_scanner_ids,
    normalize_zap_config,
    validate_active_scan_authorization,
)
from app.services.zap_url_scope import (
    UrlScope,
    describe_web_scope,
    url_in_scope,
    validate_web_target,
)

MAX_STORED_EVIDENCE_CHARS = 8000
POLL_INTERVAL_SECONDS = 3

ARTIFACT_KIND_ZAP_ALERTS = "zap_alerts"
ARTIFACT_KIND_ZAP_SPIDER = "zap_spider"
ARTIFACT_KIND_ZAP_LOG = "zap_log"


@dataclass
class ZapPreparedScan:
    """A validated ZAP scan request ready to become a persistent job."""

    campaign_target: Any
    profile: str
    config: Dict[str, Any]
    scope: UrlScope
    warnings: List[str] = field(default_factory=list)


@dataclass
class ZapExecutionOutcome:
    status: str  # completed | failed | cancelled
    error: Optional[str] = None
    duration_seconds: float = 0.0
    cancelled: bool = False
    timed_out: bool = False
    warnings: List[str] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Request validation / job creation
# ---------------------------------------------------------------------------


def validate_zap_scan_request(
    campaign_target: Any,
    profile: str,
    raw_config: Optional[Dict[str, Any]],
    authorization_acknowledged: bool,
) -> Tuple[Optional[ZapPreparedScan], List[str]]:
    """Validate authorization, active-scan gate, URL scope and configuration."""

    errors: List[str] = []
    warnings: List[str] = []

    normalized, config_errors, config_warnings = normalize_zap_config(profile, raw_config)
    errors.extend(config_errors)
    warnings.extend(config_warnings)

    # A bare domain (e.g. ``app.example.com``) is a valid web application target;
    # normalise it to ``https://`` so ZAP's URL scope accepts it. Already-schemed
    # URLs pass through unchanged. This does not affect target-type classification
    # (that is decided centrally, independent of DNS/scheme).
    _web_url = campaign_target.target.strip()
    if _web_url and "://" not in _web_url:
        _web_url = "https://" + _web_url

    scope = validate_web_target(_web_url)
    if not scope.ok:
        errors.append(f"Target '{campaign_target.target}' rejected: {scope.error}")
    else:
        warnings.extend(
            [
                "Web target scope: only the authorized host is crawled/attacked.",
            ]
        )

    enable_active = bool(normalized.get("enable_active_scan"))
    _, auth_errors = validate_active_scan_authorization(
        authorization_acknowledged=authorization_acknowledged,
        enable_active_scan=enable_active,
    )
    errors.extend(auth_errors)

    if enable_active:
        warnings.append(
            "ACTIVE scanning is enabled: controlled attack payloads will be sent "
            "to the authorized target. Excluded disruptive rules by default."
        )

    if errors:
        return None, errors

    return (
        ZapPreparedScan(
            campaign_target=campaign_target,
            profile=normalized["profile"],
            config=normalized,
            scope=scope,
            warnings=warnings,
        ),
        [],
    )


def create_zap_job(
    db: Session,
    prepared: ZapPreparedScan,
    *,
    actor: str = "api",
) -> ScanJob:
    """Create a persistent ZAP scan job in the transactional outbox."""

    job = create_job(
        db,
        campaign_target_id=prepared.campaign_target.id,
        scanner_type="zap",
        profile=prepared.profile,
        config=prepared.config,
    )
    job.authorization_acknowledged = True
    job.authorized_at = utcnow()
    job.dispatch_state = "pending_dispatch"
    add_event(
        db,
        job.id,
        "zap_scan_requested",
        (
            f"actor={actor} profile={prepared.profile} "
            f"target={prepared.scope.url} scan_mode={prepared.config.get('scan_mode')} "
            f"active={prepared.config.get('enable_active_scan')} "
            f"spider={prepared.config.get('enable_spider')} "
            f"ajax={prepared.config.get('enable_ajax_spider')}"
        ),
        commit=False,
    )
    for warning in prepared.warnings:
        add_event(db, job.id, "zap_config_warning", warning, commit=False)
    db.commit()
    db.refresh(job)
    return job


# ---------------------------------------------------------------------------
# Finding / artifact persistence
# ---------------------------------------------------------------------------


def upsert_zap_finding(
    db: Session,
    job: ScanJob,
    data: Dict[str, Any],
    *,
    campaign_id: Optional[uuid.UUID],
    asset_id: Optional[uuid.UUID],
) -> str:
    """Create or refresh a ZAP finding (deduplicated by stable key)."""

    now = utcnow()
    evidence = (data.get("evidence") or "")[:MAX_STORED_EVIDENCE_CHARS]
    existing = db.scalar(
        select(Finding).where(
            Finding.campaign_target_id == job.campaign_target_id,
            Finding.detection_source == "zap",
            Finding.scanner_finding_id == data["key"],
        )
    )
    if existing is not None:
        existing.last_detected = now
        existing.severity = data["severity"]
        existing.evidence = evidence
        existing.description = data.get("description") or existing.description
        existing.title = data.get("title") or existing.title
        existing.url = data.get("url") or existing.url
        existing.parameter = data.get("parameter") or existing.parameter
        existing.remediation = data.get("remediation") or existing.remediation
        if data.get("cwe_id"):
            existing.cwe_id = data["cwe_id"]
        db.flush()
        return "updated"

    finding = Finding(
        campaign_id=campaign_id,
        campaign_target_id=job.campaign_target_id,
        scan_job_id=job.id,
        asset_id=asset_id,
        title=(data.get("title") or "ZAP finding")[:500],
        description=data.get("description"),
        severity=data["severity"],
        cvss_score=None,  # ZAP does not report a CVSS score; never fabricated.
        cve_id=None,      # ZAP alerts do not carry a CVE; never fabricated.
        cwe_id=data.get("cwe_id"),
        affected_asset=data.get("affected_asset"),
        affected_service=data.get("affected_service"),
        port=data.get("port"),
        protocol=data.get("protocol"),
        url=data.get("url"),
        parameter=data.get("parameter"),
        detection_source="zap",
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
            evidence_type="zap_alert",
            content=evidence,
            file_size_bytes=len(evidence.encode("utf-8")),
        )
    )
    raw = data.get("raw_evidence")
    if raw:
        db.add(
            FindingEvidence(
                finding_id=finding.id,
                evidence_type="zap_alert_json",
                content=raw,
                file_size_bytes=len(raw.encode("utf-8")),
            )
        )
    for reference in data.get("references") or []:
        db.add(
            VulnerabilityReference(
                finding_id=finding.id,
                source=reference.get("source") or "OWASP ZAP",
                url=reference.get("url"),
                reference_id=reference.get("reference_id"),
                description=reference.get("description"),
            )
        )
    db.flush()
    return "created"


def persist_alert_findings(
    db: Session,
    job: ScanJob,
    alerts_json: str,
    target: str,
) -> Dict[str, Any]:
    """Parse alert JSON, persist findings (deduplicated), return counts."""

    run = parse_zap_alerts(alerts_json)
    for parse_error in run.parse_errors:
        add_event(db, job.id, "zap_parse_warning", parse_error)

    counts: Dict[str, Any] = {
        "total_alert_records": run.total_records,
        "parsed_alerts": run.parsed_alerts,
        "malformed_alert_records": run.malformed_records,
        "alerts_truncated": run.truncated,
        "findings_created": 0,
        "findings_deduplicated": 0,
    }

    campaign_id = job.campaign_target.campaign_id if job.campaign_target else None
    asset_id = job.campaign_target.asset_id if job.campaign_target else None

    for finding_data in build_findings(run, target):
        outcome = upsert_zap_finding(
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


def _clear_artifacts(db: Session, job_id: uuid.UUID) -> None:
    from sqlalchemy import delete

    db.execute(delete(ScanArtifact).where(ScanArtifact.scan_job_id == job_id))
    db.flush()


def _record_artifact(
    db: Session,
    job: ScanJob,
    path: str,
    *,
    kind: str,
    content_type: str,
    truncated: bool = False,
) -> Optional[Dict[str, Any]]:
    try:
        artifact = artifact_store.record_file(path, content_type=content_type, truncated=truncated)
    except OSError as exc:  # pragma: no cover - disk failure path
        add_event(db, job.id, "zap_artifact_warning", f"{kind} artifact failed: {exc}")
        return None
    db.add(
        ScanArtifact(
            scan_job_id=job.id,
            kind=kind,
            file_path=artifact.path,
            file_name=artifact.file_name,
            content_type=content_type,
            checksum=artifact.checksum,
            size_bytes=artifact.size_bytes,
            truncated=truncated,
        )
    )
    return {
        "path": artifact.path,
        "checksum": artifact.checksum,
        "size_bytes": artifact.size_bytes,
    }


def persist_zap_artifacts(
    db: Session,
    job: ScanJob,
    *,
    alerts_json: str,
    spider_results: List[str],
    log_lines: List[str],
) -> Dict[str, Any]:
    """Persist alert JSON, spider results and an execution log for a job."""

    _clear_artifacts(db, job.id)

    directory = artifact_store.job_artifact_dir(job.id, "zap")
    recorded: Dict[str, Any] = {}

    alerts_artifact = artifact_store.write_bytes(
        os.path.join(str(directory), "zap_alerts.json"),
        alerts_json.encode("utf-8", errors="replace"),
        content_type="application/json",
        limit=int(settings.ZAP_MAX_OUTPUT_BYTES),
    )
    _record_artifact(
        db,
        job,
        alerts_artifact.path,
        kind=ARTIFACT_KIND_ZAP_ALERTS,
        content_type="application/json",
        truncated=alerts_artifact.truncated,
    )
    job.raw_output_path = alerts_artifact.path
    job.raw_output_checksum = alerts_artifact.checksum
    job.raw_output_size_bytes = alerts_artifact.size_bytes
    recorded["alerts"] = {
        "path": alerts_artifact.path,
        "checksum": alerts_artifact.checksum,
        "size_bytes": alerts_artifact.size_bytes,
    }

    if spider_results:
        spider_payload = "\n".join(spider_results).encode("utf-8", errors="replace")
        spider_artifact = artifact_store.write_bytes(
            os.path.join(str(directory), "zap_spider.txt"),
            spider_payload,
            content_type="text/plain",
            limit=int(settings.ZAP_MAX_OUTPUT_BYTES),
        )
        _record_artifact(
            db,
            job,
            spider_artifact.path,
            kind=ARTIFACT_KIND_ZAP_SPIDER,
            content_type="text/plain",
            truncated=spider_artifact.truncated,
        )

    log_payload = ("\n".join(log_lines)).encode("utf-8", errors="replace")
    log_artifact = artifact_store.write_bytes(
        os.path.join(str(directory), "zap.log"),
        log_payload,
        content_type="text/plain",
        limit=int(settings.ZAP_MAX_OUTPUT_BYTES),
    )
    _record_artifact(
        db,
        job,
        log_artifact.path,
        kind=ARTIFACT_KIND_ZAP_LOG,
        content_type="text/plain",
        truncated=log_artifact.truncated,
    )

    db.flush()
    return recorded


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


def zap_capabilities() -> Dict[str, Any]:
    """Best-effort runtime capabilities of the configured ZAP service."""

    if not settings.ZAP_ENABLED:
        return {"enabled": False, "reason": "ZAP integration is disabled"}
    client = ZapClient()
    caps = client.capabilities()
    caps["enabled"] = True
    caps["pinned_version"] = settings.ZAP_PINNED_VERSION
    caps["api_url_configured"] = bool(settings.ZAP_API_URL)
    # Never expose the API key value.
    caps["api_key_configured"] = bool(settings.ZAP_API_KEY)
    caps["blocked_active_scanner_ids"] = list(blocked_active_scanner_ids())
    return caps


# ---------------------------------------------------------------------------
# Execution (called from the Celery worker)
# ---------------------------------------------------------------------------


def _apply_active_safety_policy(client: ZapClient) -> List[str]:
    """Configure the conservative active-scan policy. Returns warnings."""

    warnings: List[str] = []
    try:
        client.disable_all_active_scanners()
        scanner_map = client.list_active_scanner_ids()
        allow_ids: List[str] = []
        for policy, scanners in scanner_map.items():
            for scanner in scanners:
                sid = scanner.get("id", "")
                enabled = str(scanner.get("enabled", "")).lower() == "true"
                if sid and sid not in BLOCKED_ACTIVE_SCANNER_IDS and not enabled:
                    allow_ids.append(sid)
        # Re-enable only the safe subset (non-blocked, previously available).
        if allow_ids:
            client.enable_scanners(allow_ids)
        else:
            # Fallback: enable every scanner that is not on the blocklist.
            fallback: List[str] = []
            for _policy, scanners in scanner_map.items():
                for scanner in scanners:
                    sid = scanner.get("id", "")
                    if sid and sid not in BLOCKED_ACTIVE_SCANNER_IDS:
                        fallback.append(sid)
            if fallback:
                client.enable_scanners(fallback)
    except ZapError as exc:
        warnings.append(f"Could not fully apply the active-scan safety policy: {exc}")
    return warnings


def execute_zap_job(
    db: Session,
    job: ScanJob,
    target: str,
    config: Dict[str, Any],
    *,
    cancel_check: Optional[Callable[[], bool]] = None,
    heartbeat: Optional[Callable[[float], None]] = None,
) -> ZapExecutionOutcome:
    """Run ZAP for a persistent job, with session isolation and cancellation."""

    campaign_target = job.campaign_target
    if campaign_target is None:
        return ZapExecutionOutcome(status="failed", error="Scan job has no campaign target")

    prepared, errors = validate_zap_scan_request(
        campaign_target,
        str(config.get("profile") or job.profile),
        config,
        bool(job.authorization_acknowledged),
    )
    if prepared is None:
        return ZapExecutionOutcome(status="failed", error="; ".join(errors) or "Invalid scan request")

    if not settings.ZAP_ENABLED:
        return ZapExecutionOutcome(status="failed", error="ZAP integration is disabled")

    client = ZapClient()
    if not client.wait_ready(timeout_seconds=30, poll_seconds=3):
        return ZapExecutionOutcome(
            status="failed",
            error=f"ZAP service is not reachable at {settings.ZAP_API_URL}",
        )

    cfg = prepared.config
    target_url = prepared.scope.url
    started = time.monotonic()
    log_lines: List[str] = [f"job={job.id} target={target_url} profile={cfg['profile']}"]
    spider_results: List[str] = []
    cancelled = False
    timed_out = False
    error: Optional[str] = None

    job.scanner_version = client.get_version() or settings.ZAP_PINNED_VERSION
    job.execution_metadata_json = json.dumps(
        {
            "profile": cfg["profile"],
            "target": target_url,
            "scan_mode": cfg["scan_mode"],
            "enable_spider": cfg["enable_spider"],
            "enable_ajax_spider": cfg["enable_ajax_spider"],
            "enable_active_scan": cfg["enable_active_scan"],
            "max_crawl_duration_seconds": cfg["max_crawl_duration_seconds"],
            "max_urls": cfg["max_urls"],
            "max_depth": cfg["max_depth"],
            "request_rate": cfg["request_rate"],
            "timeout_seconds": cfg["timeout_seconds"],
            "scope": describe_web_scope(prepared.scope),
            "blocked_active_scanner_ids": list(BLOCKED_ACTIVE_SCANNER_IDS),
            "active_policy": ACTIVE_POLICY if cfg["enable_active_scan"] else None,
            "warnings": prepared.warnings,
        }
    )
    db.commit()

    add_event(
        db,
        job.id,
        "zap_execution_started",
        f"profile={cfg['profile']} target={target_url} scan_mode={cfg['scan_mode']}",
    )

    # --- session isolation ------------------------------------------------
    try:
        client.new_session()
        log_lines.append("new_session: fresh isolated ZAP session created")
    except ZapError as exc:
        return ZapExecutionOutcome(
            status="failed",
            error=f"Could not create an isolated ZAP session: {exc}",
            duration_seconds=round(time.monotonic() - started, 3),
        )

    timeout = min(int(cfg["timeout_seconds"]), int(settings.SCAN_TIMEOUT_SECONDS))
    deadline = time.monotonic() + timeout

    def _elapsed() -> float:
        return time.monotonic() - started

    def _expired() -> bool:
        return time.monotonic() > deadline

    def _should_cancel() -> bool:
        if cancel_check is not None:
            try:
                return bool(cancel_check())
            except Exception:  # pragma: no cover - defensive
                return False
        return False

    if cfg["request_rate"]:
        try:
            client.set_active_scan_delay(max(0, int(1000 / max(1, cfg["request_rate"]))))
        except ZapError as exc:
            log_lines.append(f"request_rate setup warning: {exc}")

    # --- OpenAPI import (before crawling) ---------------------------------
    if config.get("openapi_url"):
        ok = client.openapi_import_url(str(config["openapi_url"]), target_url)
        log_lines.append(f"openapi_import_url: {'ok' if ok else 'failed'}")
        add_event(db, job.id, "zap_openapi_import", f"url import {'ok' if ok else 'failed'}")

    # --- Spider -----------------------------------------------------------
    spider_id: Optional[int] = None
    if cfg["enable_spider"]:
        try:
            spider_id = client.spider_scan(
                target_url,
                max_children=cfg["max_urls"],
            )
            log_lines.append(f"spider started id={spider_id}")
            add_event(db, job.id, "zap_spider_started", f"scan_id={spider_id}")
        except ZapError as exc:
            error = f"Spider could not start: {exc}"

    # --- AJAX Spider (optional, opt-in) -----------------------------------
    ajax_started = False
    if not error and cfg["enable_ajax_spider"]:
        caps = client.capabilities()
        if not caps.get("ajax_spider"):
            add_event(
                db,
                job.id,
                "zap_ajax_unavailable",
                "AJAX Spider is not available in the ZAP service; continuing without it",
            )
            log_lines.append("ajax_spider: unavailable")
        else:
            try:
                if cfg["max_ajax_duration_seconds"]:
                    client.ajax_spider_set_max_duration(
                        max(1, int(cfg["max_ajax_duration_seconds"] // 60)) or 1
                    )
                client.ajax_spider_scan(target_url)
                ajax_started = True
                log_lines.append("ajax_spider started")
                add_event(db, job.id, "zap_ajax_started", "AJAX Spider started")
            except ZapError as exc:
                log_lines.append(f"ajax_spider start warning: {exc}")

    # --- Passive scan enablement ------------------------------------------
    try:
        client.enable_all_passive_scanners()
    except ZapError as exc:
        log_lines.append(f"pscan enable warning: {exc}")

    # --- Active scan (opt-in, authorized) ---------------------------------
    ascan_id: Optional[int] = None
    if not error and cfg["enable_active_scan"]:
        for warning in _apply_active_safety_policy(client):
            log_lines.append(f"active policy warning: {warning}")
        try:
            ascan_id = client.ascan_scan(target_url)
            log_lines.append(f"active scan started id={ascan_id}")
            add_event(db, job.id, "zap_active_scan_started", f"scan_id={ascan_id}")
        except ZapError as exc:
            error = f"Active scan could not start: {exc}"

    # --- Polling loop ------------------------------------------------------
    spider_done = spider_id is None
    ascan_done = ascan_id is None
    progress_text = "Crawling"
    ajax_deadline = (
        time.monotonic() + max(1, int(cfg["max_ajax_duration_seconds"]))
        if ajax_started
        else 0.0
    )

    while not error:
        if _should_cancel():
            cancelled = True
            log_lines.append("cancellation requested; stopping ZAP scans")
            break
        if _expired():
            timed_out = True
            log_lines.append("scan exceeded the configured timeout; stopping")
            break

        if not spider_done and spider_id is not None:
            status = client.spider_status(spider_id)
            progress_text = f"Spider {status}%"
            if heartbeat is not None:
                try:
                    heartbeat(_elapsed(), progress_text)
                except Exception:  # pragma: no cover
                    pass
            if status >= 100:
                spider_done = True
                spider_results = client.spider_results(spider_id)[: cfg["max_urls"]]
                log_lines.append(f"spider finished, {len(spider_results)} URLs discovered")
                add_event(
                    db,
                    job.id,
                    "zap_spider_completed",
                    f"urls={len(spider_results)}",
                )
        else:
            if heartbeat is not None:
                try:
                    heartbeat(_elapsed(), progress_text)
                except Exception:  # pragma: no cover
                    pass

        if ajax_started:
            ajax_status = client.ajax_spider_status()
            if ajax_status.lower() in {"stopped", "finished"} or (
                ajax_deadline and time.monotonic() > ajax_deadline
            ):
                if ajax_status.lower() not in {"stopped", "finished"}:
                    client.ajax_spider_stop()
                ajax_started = False
                log_lines.append("ajax_spider finished")
                add_event(db, job.id, "zap_ajax_completed", f"status={ajax_status}")

        if not ascan_done and ascan_id is not None:
            ascan_status = client.ascan_status(ascan_id)
            progress_text = f"Active scan {ascan_status}%"
            if heartbeat is not None:
                try:
                    heartbeat(_elapsed(), progress_text)
                except Exception:  # pragma: no cover
                    pass
            if ascan_status >= 100:
                ascan_done = True
                log_lines.append("active scan finished")
                add_event(db, job.id, "zap_active_scan_completed", "progress=100")

        if spider_done and ascan_done and not ajax_started:
            # Passive scan may still be draining records; wait until it drains.
            if client.pscan_records_to_scan() == 0:
                break

        time.sleep(POLL_INTERVAL_SECONDS)

    # --- Cancellation / timeout teardown ----------------------------------
    if cancelled or timed_out:
        if spider_id is not None and not spider_done:
            client.spider_stop(spider_id)
        if ascan_id is not None and not ascan_done:
            client.ascan_stop(ascan_id)
        if ajax_started:
            client.ajax_spider_stop()

    # --- Collect alerts ----------------------------------------------------
    alerts_json = "[]"
    try:
        alerts = client.alerts(base_url=target_url)
        alerts_json = json.dumps({"alerts": alerts}, default=str)
    except (ZapError, TypeError, ValueError) as exc:
        log_lines.append(f"alert retrieval warning: {exc}")

    counts = persist_alert_findings(db, job, alerts_json, target_url)
    log_lines.append(
        f"alerts={counts['parsed_alerts']} findings_created={counts['findings_created']} "
        f"deduplicated={counts['findings_deduplicated']}"
    )
    add_event(
        db,
        job.id,
        "zap_results_persisted",
        (
            f"alerts={counts['parsed_alerts']} "
            f"findings_created={counts['findings_created']} "
            f"findings_deduplicated={counts['findings_deduplicated']}"
        ),
    )

    artifacts = persist_zap_artifacts(
        db,
        job,
        alerts_json=alerts_json,
        spider_results=spider_results,
        log_lines=log_lines,
    )

    summary = {
        "duration_seconds": round(_elapsed(), 3),
        "urls_discovered": len(spider_results),
        "alerts": counts["parsed_alerts"],
        "findings_created": counts["findings_created"],
        "findings_deduplicated": counts["findings_deduplicated"],
        "malformed_alert_records": counts["malformed_alert_records"],
        "cancelled": cancelled,
        "timed_out": timed_out,
        "artifacts": artifacts,
    }
    metadata = execution_metadata(job)
    metadata["summary"] = summary
    job.execution_metadata_json = json.dumps(metadata, default=str)
    db.commit()

    outcome = ZapExecutionOutcome(
        status="completed",
        duration_seconds=summary["duration_seconds"],
        cancelled=cancelled,
        timed_out=timed_out,
        warnings=prepared.warnings,
        summary=summary,
    )
    if cancelled:
        outcome.status = "cancelled"
        outcome.error = "Scan cancelled by user request"
    elif timed_out:
        outcome.status = "failed"
        outcome.error = f"ZAP scan exceeded the {timeout}s timeout and was stopped"
    elif error:
        outcome.status = "failed"
        outcome.error = error
    return outcome
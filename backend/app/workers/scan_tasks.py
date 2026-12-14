"""Celery tasks for scan execution, campaign orchestration and recovery."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from celery import shared_task
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.db.session import SessionLocal
from app.models.campaign import AssessmentCampaign, CampaignStatus, CampaignTarget, TargetStatus
from app.models.finding import Finding, FindingEvidence
from app.models.scan import ScanEvent, ScanJob, ScanJobStatus
from app.services.queue_service import (
    add_event,
    mark_queued,
    reconcile_stale_jobs,
    request_cancellation,
    transition_job,
    utcnow,
)


ACTIVE_JOB_STATUSES = {ScanJobStatus.QUEUED, ScanJobStatus.RUNNING}
TERMINAL_JOB_STATUSES = {
    ScanJobStatus.COMPLETED,
    ScanJobStatus.FAILED,
    ScanJobStatus.CANCELLED,
}


class SafeTestAdapter:
    """Internal safe workload used for queue orchestration testing."""

    scanner_type = "safe_test"

    def validate_config(self, config: Dict[str, Any]) -> tuple[bool, str]:
        duration = config.get("duration_seconds", 1)
        if not isinstance(duration, (int, float)) or duration < 0 or duration > 60:
            return False, "duration_seconds must be between 0 and 60"
        return True, ""

    def health_check(self):
        return type("Health", (), {"ok": True, "message": "safe test adapter ready"})()

    def execute(self, config: Dict[str, Any]) -> Dict[str, Any]:
        duration = float(config.get("duration_seconds", 1))
        fail = bool(config.get("fail", False))
        time.sleep(min(duration, 60))
        if fail:
            raise RuntimeError("Safe test adapter forced failure")
        return {
            "findings": [
                {
                    "title": "Safe test completed",
                    "severity": "informational",
                    "detection_source": "safe_test",
                }
            ]
        }


# --- Nmap execution helpers -------------------------------------------------


def _cancel_check(job_id: uuid.UUID):
    """Return a callable that reports whether cancellation was requested.

    A dedicated short-lived session is used so the running scan can observe a
    cancellation requested by the API without sharing the task's session.
    """

    def check() -> bool:
        session = SessionLocal()
        try:
            row = session.execute(
                select(ScanJob.cancel_requested, ScanJob.status).where(
                    ScanJob.id == job_id
                )
            ).first()
            if row is None:
                return True
            return bool(row[0]) or row[1] == ScanJobStatus.CANCELLED
        except Exception:  # pragma: no cover - transient DB error
            return False
        finally:
            session.close()

    return check


def _progress_heartbeat(job_id: uuid.UUID):
    """Return a throttled callback that keeps the job heartbeat fresh."""

    interval = max(5, int(settings.NMAP_PROGRESS_HEARTBEAT_SECONDS))
    state = {"last": 0.0}

    def beat(elapsed: float) -> None:
        if elapsed - state["last"] < interval:
            return
        state["last"] = elapsed
        session = SessionLocal()
        try:
            job = session.get(ScanJob, job_id)
            if job is not None and job.status == ScanJobStatus.RUNNING:
                job.progress_state = f"Scanning ({int(elapsed)}s)"
                session.commit()
        except Exception:  # pragma: no cover - transient DB error
            session.rollback()
        finally:
            session.close()

    return beat


def _zap_progress_heartbeat(job_id: uuid.UUID):
    """Heartbeat callback that records live ZAP progress text."""

    interval = max(5, int(settings.ZAP_PROGRESS_HEARTBEAT_SECONDS))
    state = {"last": 0.0}

    def beat(elapsed: float, progress_text: str = "") -> None:
        if elapsed - state["last"] < interval:
            return
        state["last"] = elapsed
        session = SessionLocal()
        try:
            job = session.get(ScanJob, job_id)
            if job is not None and job.status == ScanJobStatus.RUNNING:
                text = progress_text or f"Scanning ({int(elapsed)}s)"
                job.progress_state = text[:64]
                # Updated timestamp is the durable liveness lease used by the
                # cleanup reconciler after worker loss.
                job.updated_at = utcnow()
                session.commit()
        except Exception:  # pragma: no cover - transient DB error
            session.rollback()
        finally:
            session.close()

    return beat


def _persist_finding(
    db: Session,
    job: ScanJob,
    raw_output: str,
    adapter_name: str,
    target: str,
) -> None:
    finding = Finding(
        campaign_id=job.campaign_target.campaign_id if job.campaign_target else None,
        campaign_target_id=job.campaign_target_id,
        scan_job_id=job.id,
        asset_id=job.campaign_target.asset_id if job.campaign_target else None,
        title=f"{adapter_name} scan completed",
        description=f"Completed scan of {target}",
        severity="informational",
        detection_source=adapter_name,
        scanner_finding_id=str(job.id),
        affected_asset=target,
        first_detected=utcnow(),
        last_detected=utcnow(),
    )
    db.add(finding)
    db.flush()
    db.add(
        FindingEvidence(
            finding_id=finding.id,
            content=raw_output[:8000] if raw_output else None,
            file_path=None,
            checksum=None,
            file_size_bytes=min(len(raw_output), settings.MAX_OUTPUT_SIZE_BYTES),
        )
    )


def _run_real_adapter(
    adapter: Any,
    target: str,
    config: Dict[str, Any],
    job: ScanJob,
    db: Session,
) -> None:
    """Execute a scanner binary via safe argument-list subprocess."""

    health = adapter.health_check()
    if not health.ok:
        raise RuntimeError(f"Adapter health check failed: {health.message}")

    command = adapter.build_command(target, config)
    env = {**os.environ, **(config.get("env", {})), "VA_SCAN_ID": str(job.id)}
    timeout = int(config.get("timeout_seconds", settings.SCAN_TIMEOUT_SECONDS))
    raw_output = ""

    with tempfile.NamedTemporaryFile(
        mode="wb", suffix=".output", delete=False, dir="/tmp"
    ) as tmp:
        tmp_output_path = tmp.name

    try:
        job.raw_output_path = tmp_output_path
        proc = subprocess.run(
            command.argv,
            capture_output=True,
            timeout=timeout,
            env=env,
            shell=False,
        )
        output = proc.stdout + b"\n---STDERR---\n" + proc.stderr
        output = output[: settings.MAX_OUTPUT_SIZE_BYTES]
        with open(tmp_output_path, "wb") as out:
            out.write(output)
        raw_output = output.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Scan timed out after {timeout}s")
    finally:
        if os.path.exists(tmp_output_path):
            job.raw_output_size_bytes = os.path.getsize(tmp_output_path)

    _persist_finding(db, job, raw_output, job.scanner_type, target)


@shared_task(name="app.workers.scan_tasks.execute_scan_task", bind=True)
def execute_scan_task(self, task_data: Dict[str, Any]) -> Dict[str, Any]:
    """Execute a persisted scan job with full lifecycle tracking."""

    job_id = task_data.get("scan_job_id")
    db = SessionLocal()
    try:
        job = db.get(ScanJob, uuid.UUID(str(job_id)))
        if job is None:
            return {"status": "failed", "error": "job not found"}

        # A job without recorded valid authorization must never execute, even
        # if a task message was delivered out of band.
        if job.authorization_acknowledged is not True:
            error = (
                "Job has no recorded authorization acknowledgement; refusing to execute"
            )
            add_event(db, job.id, "authorization_missing", error)
            transition_job(
                db,
                job.id,
                ScanJobStatus.FAILED,
                message=error,
                error_message=error,
            )
            return {"status": "failed", "error": error, "scan_job_id": str(job.id)}

        if job.status == ScanJobStatus.CANCELLED or job.cancel_requested:
            request_cancellation(db, job.id)
            return {"status": "cancelled", "scan_job_id": str(job.id)}

        if job.status == ScanJobStatus.PENDING:
            # The dispatcher may hand the task to the worker before its own
            # QUEUED commit is visible to this connection. Adopt the PENDING job
            # rather than skipping it, so immediate-dispatch scans execute.
            add_event(
                db,
                job.id,
                "job_adopted_pending",
                "Worker received job still in PENDING; adopting as queued",
            )
            job.status = ScanJobStatus.QUEUED
            job.queued_at = job.queued_at or utcnow()
            job.dispatch_state = "dispatched"
            db.commit()
            db.refresh(job)

        if job.status != ScanJobStatus.QUEUED:
            return {
                "status": "skipped",
                "reason": f"unexpected status {job.status}",
                "scan_job_id": str(job.id),
            }

        transition_job(
            db,
            job.id,
            ScanJobStatus.RUNNING,
            message=f"Worker {self.request.hostname} started job",
            worker_name=self.request.hostname,
        )
        add_event(db, job.id, "worker_received", f"Task received by {self.request.hostname}")
        add_event(db, job.id, "scan_started", "Scan execution started")

        target = task_data.get("target", "")
        config = task_data.get("config", {})
        adapter_type = task_data.get("adapter_type", job.scanner_type)

        try:
            if job.cancel_requested:
                request_cancellation(db, job.id)
                return {"status": "cancelled", "scan_job_id": str(job.id)}

            if adapter_type == "safe_test":
                adapter = SafeTestAdapter()
                ok, msg = adapter.validate_config(config)
                if not ok:
                    raise ValueError(msg)
                result = adapter.execute(config)
                _persist_finding(
                    db,
                    job,
                    json.dumps(result),
                    adapter_type,
                    target,
                )
                add_event(db, job.id, "progress_updated", "Processing results")
                add_event(db, job.id, "scan_completed", "Scan completed successfully")
                transition_job(
                    db, job.id, ScanJobStatus.COMPLETED, message="Scan completed"
                )
                return {"status": "completed", "scan_job_id": str(job.id)}

            if adapter_type == "nmap":
                from app.services.nmap_service import execute_nmap_job

                add_event(db, job.id, "nmap_scan_started", f"target={target}")
                outcome = execute_nmap_job(
                    db,
                    job,
                    target,
                    config,
                    cancel_check=_cancel_check(job.id),
                    heartbeat=_progress_heartbeat(job.id),
                )
                # The heartbeat/cancel helpers use separate sessions; drop the
                # local snapshot so state transitions read fresh row values.
                db.expire_all()

                if outcome.status == "cancelled":
                    add_event(
                        db, job.id, "scan_cancelled", outcome.error or "Scan cancelled"
                    )
                    transition_job(
                        db,
                        job.id,
                        ScanJobStatus.CANCELLED,
                        message=outcome.error or "Scan cancelled",
                    )
                    return {"status": "cancelled", "scan_job_id": str(job.id)}

                if outcome.status == "failed":
                    add_event(db, job.id, "scan_failed", outcome.error or "Scan failed")
                    transition_job(
                        db,
                        job.id,
                        ScanJobStatus.FAILED,
                        message=outcome.error or "Scan failed",
                        error_message=outcome.error or "Scan failed",
                    )
                    return {
                        "status": "failed",
                        "error": outcome.error,
                        "scan_job_id": str(job.id),
                    }

                summary = outcome.summary or {}
                add_event(
                    db,
                    job.id,
                    "scan_completed",
                    (
                        f"Nmap scan completed: hosts={summary.get('hosts', 0)} "
                        f"open_ports={summary.get('open_ports', 0)} "
                        f"findings={summary.get('findings_created', 0)}"
                    ),
                )
                transition_job(
                    db, job.id, ScanJobStatus.COMPLETED, message="Scan completed"
                )
                return {
                    "status": "completed",
                    "scan_job_id": str(job.id),
                    "summary": summary,
                }

            if adapter_type == "nuclei":
                from app.services.nuclei_service import execute_nuclei_job

                add_event(db, job.id, "nuclei_scan_started", f"target={target}")
                outcome = execute_nuclei_job(
                    db,
                    job,
                    target,
                    config,
                    cancel_check=_cancel_check(job.id),
                    heartbeat=_progress_heartbeat(job.id),
                )
                # Heartbeat/cancel helpers use separate sessions; drop the local
                # snapshot so state transitions read fresh row values.
                db.expire_all()

                if outcome.status == "cancelled":
                    add_event(
                        db, job.id, "scan_cancelled", outcome.error or "Scan cancelled"
                    )
                    transition_job(
                        db,
                        job.id,
                        ScanJobStatus.CANCELLED,
                        message=outcome.error or "Scan cancelled",
                    )
                    return {"status": "cancelled", "scan_job_id": str(job.id)}

                if outcome.status == "failed":
                    add_event(db, job.id, "scan_failed", outcome.error or "Scan failed")
                    transition_job(
                        db,
                        job.id,
                        ScanJobStatus.FAILED,
                        message=outcome.error or "Scan failed",
                        error_message=outcome.error or "Scan failed",
                    )
                    return {
                        "status": "failed",
                        "error": outcome.error,
                        "scan_job_id": str(job.id),
                    }

                summary = outcome.summary or {}
                add_event(
                    db,
                    job.id,
                    "scan_completed",
                    (
                        f"Nuclei scan completed: matches={summary.get('matches', 0)} "
                        f"findings={summary.get('findings_created', 0)} "
                        f"deduplicated={summary.get('findings_deduplicated', 0)}"
                    ),
                )
                transition_job(
                    db, job.id, ScanJobStatus.COMPLETED, message="Scan completed"
                )
                return {
                    "status": "completed",
                    "scan_job_id": str(job.id),
                    "summary": summary,
                }

            if adapter_type == "zap":
                from app.services.zap_service import execute_zap_job

                add_event(db, job.id, "zap_scan_started", f"target={target}")
                outcome = execute_zap_job(
                    db,
                    job,
                    target,
                    config,
                    cancel_check=_cancel_check(job.id),
                    heartbeat=_zap_progress_heartbeat(job.id),
                )
                # Heartbeat/cancel helpers use separate sessions; drop the local
                # snapshot so state transitions read fresh row values.
                db.expire_all()

                if outcome.status == "cleanup_pending":
                    # Do not terminalize: RUNNING holds the admission slot while
                    # the durable cleanup record awaits reconciler confirmation.
                    return {
                        "status": "cleanup_pending",
                        "error": outcome.error,
                        "scan_job_id": str(job.id),
                    }

                if outcome.status == "cancelled":
                    add_event(
                        db, job.id, "scan_cancelled", outcome.error or "Scan cancelled"
                    )
                    transition_job(
                        db,
                        job.id,
                        ScanJobStatus.CANCELLED,
                        message=outcome.error or "Scan cancelled",
                    )
                    return {"status": "cancelled", "scan_job_id": str(job.id)}

                if outcome.status == "failed":
                    add_event(db, job.id, "scan_failed", outcome.error or "Scan failed")
                    transition_job(
                        db,
                        job.id,
                        ScanJobStatus.FAILED,
                        message=outcome.error or "Scan failed",
                        error_message=outcome.error or "Scan failed",
                    )
                    return {
                        "status": "failed",
                        "error": outcome.error,
                        "scan_job_id": str(job.id),
                    }

                summary = outcome.summary or {}
                add_event(
                    db,
                    job.id,
                    "scan_completed",
                    (
                        f"ZAP scan completed: alerts={summary.get('alerts', 0)} "
                        f"findings={summary.get('findings_created', 0)} "
                        f"deduplicated={summary.get('findings_deduplicated', 0)} "
                        f"urls={summary.get('urls_discovered', 0)}"
                    ),
                )
                transition_job(
                    db, job.id, ScanJobStatus.COMPLETED, message="Scan completed"
                )
                return {
                    "status": "completed",
                    "scan_job_id": str(job.id),
                    "summary": summary,
                }

            from app.services.scanner_adapters import get_adapter

            adapter = get_adapter(adapter_type)
            if adapter is None:
                raise RuntimeError(f"Unknown adapter: {adapter_type}")
            _run_real_adapter(adapter, target, config, job, db)

            add_event(db, job.id, "progress_updated", "Processing results")
            add_event(db, job.id, "scan_completed", "Scan completed successfully")
            transition_job(db, job.id, ScanJobStatus.COMPLETED, message="Scan completed")
            return {"status": "completed", "scan_job_id": str(job.id)}

        except Exception as exc:
            if job.cancel_requested:
                request_cancellation(db, job.id)
                return {"status": "cancelled", "scan_job_id": str(job.id)}
            error = str(exc)
            add_event(db, job.id, "scan_failed", error)
            transition_job(
                db,
                job.id,
                ScanJobStatus.FAILED,
                message=error,
                error_message=error,
            )
            return {"status": "failed", "error": error, "scan_job_id": str(job.id)}
    finally:
        db.close()


@shared_task(name="app.workers.scan_tasks.execute_zap_scan_task", bind=True)
def execute_zap_scan_task(self, task_data: Dict[str, Any]) -> Dict[str, Any]:
    """ZAP-only queue entrypoint, isolated from shared scanner task limits."""
    return execute_scan_task.run(task_data)


@shared_task(name="app.workers.scan_tasks.reconcile_zap_cleanup_task")
def reconcile_zap_cleanup_task() -> Dict[str, Any]:
    """Retry stop verification for ZAP jobs durably marked cleanup-pending."""
    from app.services.zap_client import ZapClient, ZapError
    from app.services.zap_service import execution_metadata

    db = SessionLocal()
    verified = 0
    pending = 0
    try:
        # Cleanup metadata is persisted on the existing job row. Inspect only
        # stale RUNNING ZAP jobs; normal active jobs keep their lease fresh via
        # worker heartbeats and are not reconciled by this task.
        from datetime import timedelta
        cutoff = utcnow() - timedelta(seconds=max(60, settings.ZAP_PROGRESS_HEARTBEAT_SECONDS * 3))
        rows = list(db.scalars(select(ScanJob).where(
            ScanJob.scanner_type == "zap",
            ScanJob.status == ScanJobStatus.RUNNING,
            ScanJob.updated_at < cutoff,
        )))
        client = ZapClient()
        for job in rows:
            cleanup = execution_metadata(job).get("zap_cleanup") or {}
            if cleanup.get("phase") not in {"cleanup_pending", "stop_unconfirmed", "stop_requested"}:
                continue
            try:
                spider_id = cleanup.get("spider_id")
                active_id = cleanup.get("active_scan_id")
                # ZAP reports 100 for both completed and stopped scans. After
                # a worker interruption, that response cannot prove that our
                # stop request terminated the scan, so only completion already
                # observed by the original worker is accepted as verified.
                spider_ok = spider_id is None or bool(cleanup.get("spider_completed"))
                active_ok = active_id is None or bool(cleanup.get("active_scan_completed"))
                ajax_ok = not cleanup.get("ajax_started") or client.ajax_spider_status() in {"stopped", "finished"}
                if not (spider_ok and active_ok and ajax_ok):
                    pending += 1
                    continue
                metadata = execution_metadata(job)
                metadata["zap_cleanup"] = {
                    **cleanup,
                    "phase": "stop_verified",
                    "termination_verified": True,
                    "verified_at": utcnow().isoformat(),
                }
                job.execution_metadata_json = json.dumps(metadata, default=str)
                # Status is intentionally kept RUNNING: reconciler cannot
                # fabricate partial results. A retry task resumes collection.
                job.progress_state = "ZAP stopped; persisting partial results"
                add_event(db, job.id, "zap_stop_verified", "ZAP phases are stopped; collecting partial results", commit=False)
                db.commit()
                target = cleanup.get("target")
                if not target:
                    pending += 1
                    continue
                alerts = client.alerts(base_url=str(target))
                alerts_json = json.dumps({"alerts": alerts}, default=str)
                from app.services.zap_service import persist_alert_findings, persist_zap_artifacts
                counts = persist_alert_findings(db, job, alerts_json, str(target))
                persist_zap_artifacts(
                    db, job, alerts_json=alerts_json, spider_results=[],
                    log_lines=["Recovered after worker interruption; ZAP stop verified."],
                )
                metadata = execution_metadata(job)
                cleanup = metadata.get("zap_cleanup") or cleanup
                metadata["zap_cleanup"] = {
                    **cleanup,
                    "phase": "partial_results_persisted",
                    "termination_verified": True,
                    "results_persisted_at": utcnow().isoformat(),
                    "findings_created": counts["findings_created"],
                    "findings_deduplicated": counts["findings_deduplicated"],
                }
                job.execution_metadata_json = json.dumps(metadata, default=str)
                db.commit()
                from app.services.queue_service import transition_job
                intended = cleanup.get("reason", "timeout")
                final_status = ScanJobStatus.CANCELLED if intended == "cancelled" else ScanJobStatus.FAILED
                transition_job(
                    db, job.id, final_status,
                    message="ZAP stopped; partial results persisted after worker recovery",
                    error_message=("Scan cancelled by user request" if final_status == ScanJobStatus.CANCELLED else "ZAP execution interrupted; partial results persisted"),
                )
                verified += 1
            except (ZapError, TypeError, ValueError) as exc:
                metadata = execution_metadata(job)
                metadata["zap_cleanup"] = {
                    **cleanup,
                    "phase": "stop_unconfirmed",
                    "last_verification_error": str(exc)[:500],
                    "last_checked_at": utcnow().isoformat(),
                }
                job.execution_metadata_json = json.dumps(metadata, default=str)
                job.progress_state = "ZAP cleanup unconfirmed; slot retained"
                db.commit()
                pending += 1
        return {"status": "ok", "stop_verified": verified, "cleanup_pending": pending}
    finally:
        db.close()


@shared_task(name="app.workers.scan_tasks.retry_job_task")
def retry_job_task(job_id: str) -> Dict[str, Any]:
    """Retry a failed job by creating a linked child job."""

    db = SessionLocal()
    try:
        job = db.get(ScanJob, uuid.UUID(job_id))
        if job is None:
            return {"status": "not_found"}
        if job.status != ScanJobStatus.FAILED:
            return {"status": "invalid_state", "current_status": job.status}
        if job.retry_count >= job.max_retries:
            return {"status": "retry_limit_reached"}

        from app.services.dispatch_service import dispatch_job

        new_job = ScanJob(
            campaign_target_id=job.campaign_target_id,
            scanner_type=job.scanner_type,
            profile=job.profile,
            status=ScanJobStatus.PENDING,
            dispatch_state="local",
            progress_state="Created",
            config_json=job.config_json,
            parent_job_id=job.id,
            retry_count=job.retry_count + 1,
            max_retries=job.max_retries,
        )
        db.add(new_job)
        db.flush()
        add_event(db, new_job.id, "retry_scheduled", f"Retry of job {job.id}", commit=False)
        db.commit()
        dispatch_job(db, new_job)
        return {"status": "ok", "new_job_id": str(new_job.id)}
    finally:
        db.close()


@shared_task(name="app.workers.scan_tasks.dispatch_queued_jobs_task")
def dispatch_queued_jobs_task() -> Dict[str, Any]:
    """Periodic dispatcher: submit queued jobs to Celery respecting slot limits.

    This is the transactional-outbox consumer: it moves DB-backed queued jobs
    into the Celery queue only while admission control has headroom (global
    ``MAX_ACTIVE_TARGETS`` plus the per-scanner limit). A job that cannot be
    admitted stays in the outbox; the dispatcher never sleeps or blocks.
    """

    db = SessionLocal()
    try:
        from app.services.dispatch_service import dispatch_job

        # Jobs that still need a slot, plus jobs that already hold one but
        # whose Celery send failed or was never accepted.
        candidates = list(
            db.scalars(
                select(ScanJob)
                .where(
                    ScanJob.authorization_acknowledged.is_(True),
                    ScanJob.cancel_requested.is_(False),
                    ScanJob.status.in_([ScanJobStatus.PENDING, ScanJobStatus.QUEUED]),
                    # "local" is a reserved-but-unsent job (e.g. created inside
                    # a code path that did not go through the broker). It holds
                    # a slot like any other undelivered job and must be retried,
                    # otherwise it waits forever even with free capacity.
                    ScanJob.dispatch_state.in_(
                        ["pending_dispatch", "dispatch_failed", "local"]
                    ),
                )
                .order_by(ScanJob.created_at)
            )
        )
        if not candidates:
            return {"status": "empty"}

        submitted = 0
        waiting = 0
        from app.workers.celery_app import app as celery_app

        for job in candidates:
            # dispatch_job reserves a slot atomically (advisory lock) and only
            # sends the task when the reservation succeeded.
            if dispatch_job(db, job, celery_app=celery_app):
                submitted += 1
            else:
                waiting += 1

        return {"status": "ok", "submitted": submitted, "waiting": waiting}
    finally:
        db.close()


@shared_task(name="app.workers.scan_tasks.reconcile_jobs_task")
def reconcile_jobs_task() -> Dict[str, Any]:
    """Reconcile stale jobs and recover pending dispatches."""

    db = SessionLocal()
    try:
        requeued, failed = reconcile_stale_jobs(db)
        from app.services.dispatch_service import recover_pending_dispatches

        recovered = recover_pending_dispatches(db)
        return {
            "status": "ok",
            "requeued": requeued,
            "failed": failed,
            "dispatch_recovered": recovered,
        }
    finally:
        db.close()


@shared_task(name="app.workers.scan_tasks.nmap_health_probe")
def nmap_health_probe() -> Dict[str, Any]:
    """Probe Nmap availability *inside the scanner worker*.

    The API container intentionally carries no scanner binaries, so the only
    accurate health signal is the one produced by the execution environment that
    actually runs Nmap.
    """

    try:
        from app.services.scanner_adapters import get_adapter

        health = get_adapter("nmap").health_check()
        return {
            "ok": bool(health.ok),
            "message": health.message,
            "version": health.version,
            "details": health.details,
            "worker": os.uname().nodename,
            "timestamp": utcnow().isoformat(),
        }
    except Exception as exc:  # pragma: no cover - defensive
        return {"ok": False, "message": f"Nmap probe failed: {exc}"}


@shared_task(name="app.workers.scan_tasks.nuclei_health_probe")
def nuclei_health_probe() -> Dict[str, Any]:
    """Probe Nuclei availability *inside the scanner worker*.

    The API container intentionally carries no scanner binaries, so the only
    accurate health signal is the one produced by the execution environment that
    actually runs Nuclei.
    """

    try:
        from app.services.scanner_adapters import get_adapter

        health = get_adapter("nuclei").health_check()
        return {
            "ok": bool(health.ok),
            "message": health.message,
            "version": health.version,
            "details": health.details,
            "worker": os.uname().nodename,
            "timestamp": utcnow().isoformat(),
        }
    except Exception as exc:  # pragma: no cover - defensive
        return {"ok": False, "message": f"Nuclei probe failed: {exc}"}


@shared_task(name="app.workers.scan_tasks.zap_health_probe")
def zap_health_probe() -> Dict[str, Any]:
    """Probe the OWASP ZAP service from *inside the execution environment*.

    The API container intentionally does not run ZAP; the authoritative signal
    comes from the worker that actually drives the ZAP JSON API.
    """

    try:
        from app.services.zap_client import ZapClient, ZapError
        from app.services.zap_profiles import blocked_active_scanner_ids

        if not settings.ZAP_ENABLED:
            return {
                "ok": False,
                "message": "ZAP integration is disabled",
                "version": None,
                "details": {"enabled": False},
            }

        client = ZapClient()
        capabilities = client.capabilities()
        version = capabilities.get("version")
        if not client.ping():
            return {
                "ok": False,
                "message": f"ZAP service is not reachable at {settings.ZAP_API_URL}",
                "version": None,
                "details": {"api_url": settings.ZAP_API_URL},
            }
        return {
            "ok": True,
            "message": "ZAP service ready",
            "version": version,
            "details": {
                "api_url": settings.ZAP_API_URL,
                "pinned_version": settings.ZAP_PINNED_VERSION,
                "version_matches_pinned": (version == settings.ZAP_PINNED_VERSION),
                "ajax_spider_available": capabilities.get("ajax_spider", False),
                "openapi_available": capabilities.get("openapi", False),
                "api_key_configured": bool(settings.ZAP_API_KEY),
                "blocked_active_scanner_ids": list(blocked_active_scanner_ids()),
            },
        }
    except Exception as exc:  # pragma: no cover - defensive
        return {
            "ok": False,
            "message": f"ZAP probe failed: {exc}",
            "version": None,
            "details": {},
        }


@shared_task(name="app.workers.scan_tasks.worker_health_task")
def worker_health_task() -> Dict[str, Any]:
    """Worker health probe task."""

    return {
        "status": "ok",
        "worker": os.uname().nodename if hasattr(os, "uname") else "unknown",
        "timestamp": utcnow().isoformat(),
    }

"""Reliable Celery dispatch with DB-backed recovery."""

from __future__ import annotations

import json
import uuid
from typing import Any, Dict, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.scan import ScanJob, ScanJobStatus
from app.services.queue_service import add_event, mark_queued


def build_task_payload(job: ScanJob, db: Session) -> Dict[str, Any]:
    """Build deterministic task payload from a persistent job."""

    target = job.campaign_target
    config = json.loads(job.config_json or "{}")
    return {
        "scan_job_id": str(job.id),
        "campaign_target_id": str(job.campaign_target_id),
        "target": target.target if target else config.get("target", ""),
        "adapter_type": job.scanner_type,
        "profile": job.profile,
        "config": config,
    }


def dispatch_job(
    db: Session,
    job: ScanJob,
    *,
    celery_app: Any = None,
) -> bool:
    """Dispatch a job to Celery using a stable task ID.

    The caller must have committed the job before dispatch. If Redis dispatch
    fails, the job remains in a recoverable pending_dispatch state.
    """

    if celery_app is None:
        from app.workers.celery_app import app as celery_app  # type: ignore

    payload = build_task_payload(job, db)
    task_id = f"scan-job-{job.id}"

    job.celery_task_id = task_id
    job.dispatch_state = "pending_dispatch"
    add_event(db, job.id, "dispatch_pending", "Dispatching job to Celery", commit=False)
    db.commit()

    try:
        result = celery_app.send_task(
            "app.workers.scan_tasks.execute_scan_task",
            kwargs={"task_data": payload},
            task_id=task_id,
            queue="scans",
        )
        mark_queued(db, job.id, str(result.id))
        add_event(db, job.id, "job_dispatched", f"Dispatched as task {result.id}")
        return True
    except Exception as exc:  # pragma: no cover - Redis failure path
        job.dispatch_state = "dispatch_failed"
        job.error_message = f"Dispatch failed: {exc}"
        add_event(db, job.id, "dispatch_failed", job.error_message, commit=False)
        db.commit()
        return False


def recover_pending_dispatches(db: Session, *, celery_app: Any = None) -> int:
    """Retry dispatch for jobs that were persisted before Redis dispatch failed."""

    jobs = list(
        db.scalars(
            select(ScanJob).where(
                ScanJob.dispatch_state.in_(["pending_dispatch", "dispatch_failed"]),
                ScanJob.status == ScanJobStatus.PENDING,
            )
        )
    )
    recovered = 0
    for job in jobs:
        if dispatch_job(db, job, celery_app=celery_app):
            recovered += 1
    return recovered
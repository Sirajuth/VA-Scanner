"""Reliable Celery dispatch with DB-backed recovery."""

from __future__ import annotations

import json
import uuid
from typing import Any, Dict, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.scan import ScanJob, ScanJobStatus
from app.services.admission_service import release_slot, reserve_slot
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


class UnauthorizedDispatchError(RuntimeError):
    """Raised when a job without recorded valid authorization is dispatched."""


def dispatch_job(
    db: Session,
    job: ScanJob,
    *,
    celery_app: Any = None,
    require_capacity: bool = False,
) -> bool:
    """Dispatch a job to Celery using a stable task ID.

    The caller must have committed the job before dispatch. If Redis dispatch
    fails, the job remains in a recoverable pending_dispatch state.

    A job can only be dispatched when the persisted authorization flag is set
    by a validated explicit acknowledgement; there is no dispatch path around
    this guard (API, outbox recovery or retry).

    Admission control is enforced for every dispatch: a job must hold a slot
    (QUEUED) before its task may be submitted. ``require_capacity`` is kept for
    callers that want an explicit "no capacity" signal; without it, a job that
    cannot be admitted is simply left in the outbox and False is returned.
    """

    if job.authorization_acknowledged is not True:
        raise UnauthorizedDispatchError(
            f"Scan job {job.id} has no recorded valid authorization; refusing to dispatch"
        )

    if celery_app is None:
        from app.workers.celery_app import app as celery_app  # type: ignore

    # Reserve a slot (no-op when the job already holds one). This commits the
    # QUEUED reservation and releases the admission advisory lock.
    if not reserve_slot(db, job):
        db.commit()
        if require_capacity:
            add_event(
                db,
                job.id,
                "dispatch_waiting",
                "No scanner slot available; job stays in the outbox",
            )
        return False
    db.commit()
    db.refresh(job)

    payload = build_task_payload(job, db)
    task_id = f"scan-job-{job.id}"

    job.celery_task_id = task_id
    job.dispatch_state = "pending_dispatch"
    add_event(db, job.id, "dispatch_pending", "Dispatching job to Celery", commit=False)
    db.commit()

    try:
        is_zap = job.scanner_type == "zap"
        result = celery_app.send_task(
            (
                "app.workers.scan_tasks.execute_zap_scan_task"
                if is_zap
                else "app.workers.scan_tasks.execute_scan_task"
            ),
            kwargs={"task_data": payload},
            task_id=task_id,
            queue="zap" if is_zap else "scans",
        )
        mark_queued(db, job.id, str(result.id))
        add_event(db, job.id, "job_dispatched", f"Dispatched as task {result.id}")
        return True
    except Exception as exc:  # pragma: no cover - Redis failure path
        # Keep the slot reserved: the job stays QUEUED and will be retried by
        # the dispatcher, so no other job can be admitted into its capacity.
        release_slot(db, job, reason=f"Dispatch failed: {exc}")
        add_event(db, job.id, "dispatch_failed", job.error_message, commit=False)
        db.commit()
        return False


def recover_pending_dispatches(db: Session, *, celery_app: Any = None) -> int:
    """Retry dispatch for jobs that were persisted before Redis dispatch failed."""

    jobs = list(
        db.scalars(
            select(ScanJob).where(
                ScanJob.dispatch_state.in_(
                    ["pending_dispatch", "dispatch_failed", "local"]
                ),
                ScanJob.status.in_([ScanJobStatus.PENDING, ScanJobStatus.QUEUED]),
            )
        )
    )
    recovered = 0
    for job in jobs:
        if dispatch_job(db, job, celery_app=celery_app):
            recovered += 1
    return recovered

"""Persistent job lifecycle and queue management services."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.models.scan import ScanEvent, ScanJob, ScanJobStatus

VALID_TRANSITIONS: Dict[str, set[str]] = {
    ScanJobStatus.PENDING: {ScanJobStatus.QUEUED, ScanJobStatus.CANCELLED},
    ScanJobStatus.QUEUED: {ScanJobStatus.RUNNING, ScanJobStatus.CANCELLED},
    ScanJobStatus.RUNNING: {
        ScanJobStatus.COMPLETED,
        ScanJobStatus.FAILED,
        ScanJobStatus.CANCELLED,
    },
    ScanJobStatus.COMPLETED: set(),
    ScanJobStatus.FAILED: {ScanJobStatus.QUEUED},
    ScanJobStatus.CANCELLED: set(),
}


def utcnow() -> datetime:
    """Return timezone-aware UTC now."""

    return datetime.now(timezone.utc)


def add_event(
    db: Session,
    job_id: uuid.UUID,
    event_type: str,
    message: Optional[str] = None,
    *,
    commit: bool = True,
) -> ScanEvent:
    """Persist a scan event."""

    event = ScanEvent(
        scan_job_id=job_id,
        event_type=event_type,
        message=message,
        created_at=utcnow(),
    )
    db.add(event)
    if commit:
        db.commit()
    return event


class InvalidTransitionError(ValueError):
    """Raised when an invalid scan job state transition is attempted."""


def transition_job(
    db: Session,
    job_id: uuid.UUID,
    new_status: str,
    *,
    message: Optional[str] = None,
    worker_name: Optional[str] = None,
    error_message: Optional[str] = None,
    force: bool = False,
) -> ScanJob:
    """Transition a job to a new status, persist timestamps and event history."""

    job = db.get(ScanJob, job_id)
    if job is None:
        raise ValueError(f"Scan job {job_id} not found")

    if job.cancel_requested and new_status != ScanJobStatus.CANCELLED and not force:
        new_status = ScanJobStatus.CANCELLED

    if job.status != new_status and not force:
        allowed = VALID_TRANSITIONS.get(job.status, set())
        if new_status not in allowed:
            raise InvalidTransitionError(
                f"Invalid transition {job.status} -> {new_status} for job {job_id}"
            )

    old_status = job.status
    job.status = new_status
    now = utcnow()

    if new_status == ScanJobStatus.QUEUED:
        job.queued_at = job.queued_at or now
        job.progress_state = "Queued"
        job.error_message = error_message
    elif new_status == ScanJobStatus.RUNNING:
        job.started_at = job.started_at or now
        job.progress_state = "Initializing"
        job.worker_name = worker_name or job.worker_name
        job.error_message = error_message
    elif new_status == ScanJobStatus.COMPLETED:
        job.completed_at = now
        job.progress_state = "Finalizing"
        job.error_message = error_message
    elif new_status == ScanJobStatus.FAILED:
        job.completed_at = now
        job.progress_state = "Failed"
        job.error_message = error_message or "Scan failed"
    elif new_status == ScanJobStatus.CANCELLED:
        job.cancelled_at = now
        job.completed_at = job.completed_at or now
        job.progress_state = "Cancelled"
        job.error_message = error_message

    add_event(
        db,
        job.id,
        f"job_{new_status}",
        message or f"Job {old_status} -> {new_status}",
        commit=False,
    )
    db.commit()
    db.refresh(job)
    return job


def create_job(
    db: Session,
    campaign_target_id: uuid.UUID,
    scanner_type: str,
    profile: str,
    config: Optional[Dict[str, Any]] = None,
    *,
    parent_job_id: Optional[uuid.UUID] = None,
    retry_count: int = 0,
) -> ScanJob:
    """Create a persistent scan job in PENDING state."""

    job = ScanJob(
        campaign_target_id=campaign_target_id,
        scanner_type=scanner_type,
        profile=profile,
        status=ScanJobStatus.PENDING,
        dispatch_state="local",
        progress_state="Created",
        config_json=json.dumps(config or {}),
        parent_job_id=parent_job_id,
        retry_count=retry_count,
    )
    db.add(job)
    db.flush()
    add_event(db, job.id, "job_created", f"Job created for scanner={scanner_type}", commit=False)
    db.commit()
    db.refresh(job)
    return job


def mark_queued(db: Session, job_id: uuid.UUID, celery_task_id: Optional[str]) -> ScanJob:
    """Mark a job as queued after successful dispatch."""

    job = db.get(ScanJob, job_id)
    if job is None:
        raise ValueError(f"Scan job {job_id} not found")
    job = transition_job(db, job_id, ScanJobStatus.QUEUED, message="Job queued in Celery")
    job.celery_task_id = celery_task_id
    job.dispatch_state = "dispatched"
    db.commit()
    db.refresh(job)
    return job


def get_job_events(db: Session, job_id: uuid.UUID) -> List[ScanEvent]:
    """Return event history for a job."""

    return list(
        db.scalars(
            select(ScanEvent)
            .where(ScanEvent.scan_job_id == job_id)
            .order_by(ScanEvent.created_at)
        )
    )


def request_cancellation(db: Session, job_id: uuid.UUID) -> ScanJob:
    """Request cancellation; transition pending/queued jobs immediately."""

    job = db.get(ScanJob, job_id)
    if job is None:
        raise ValueError(f"Scan job {job_id} not found")
    if job.status in {ScanJobStatus.COMPLETED, ScanJobStatus.CANCELLED}:
        return job

    job.cancel_requested = True
    add_event(db, job.id, "cancellation_requested", "Cancellation requested", commit=False)
    if job.status in {ScanJobStatus.PENDING, ScanJobStatus.QUEUED}:
        job.status = ScanJobStatus.CANCELLED
        job.cancelled_at = utcnow()
        job.completed_at = job.completed_at or job.cancelled_at
        job.progress_state = "Cancelled"
        add_event(db, job.id, "job_cancelled", "Queued job cancelled before execution", commit=False)
    db.commit()
    db.refresh(job)
    return job


def reconcile_stale_jobs(
    db: Session,
    *,
    stale_after_seconds: int = 300,
) -> Tuple[int, int]:
    """Reconcile stale running/dispatched jobs after worker interruption.

    Returns (requeued, failed) counts.
    """

    cutoff = datetime.fromtimestamp(
        utcnow().timestamp() - stale_after_seconds, tz=timezone.utc
    )
    stale_running = list(
        db.scalars(
            select(ScanJob).where(
                ScanJob.status == ScanJobStatus.RUNNING,
                ScanJob.updated_at < cutoff,
                ScanJob.cancel_requested.is_(False),
            )
        )
    )
    # Stale queued jobs: dispatched to Celery but never picked up (task lost).
    stale_queued = list(
        db.scalars(
            select(ScanJob).where(
                ScanJob.status == ScanJobStatus.QUEUED,
                ScanJob.dispatch_state == "dispatched",
                ScanJob.updated_at < cutoff,
                ScanJob.cancel_requested.is_(False),
            )
        )
    )
    requeued = 0
    failed = 0
    for job in stale_running:
        if job.retry_count < job.max_retries:
            job.status = ScanJobStatus.QUEUED
            job.retry_count += 1
            job.progress_state = "Requeued after interruption"
            job.dispatch_state = "pending_dispatch"
            job.celery_task_id = None
            job.worker_name = None
            add_event(db, job.id, "job_requeued", "Stale running job requeued", commit=False)
            requeued += 1
        else:
            job.status = ScanJobStatus.FAILED
    for job in stale_queued:
        if job.retry_count < job.max_retries:
            # Redispatch by moving back to the outbox.
            job.dispatch_state = "pending_dispatch"
            job.celery_task_id = None
            job.retry_count += 1
            add_event(
                db, job.id, "job_redispatch",
                "Stale queued job returned to dispatch outbox", commit=False,
            )
            requeued += 1
        else:
            job.status = ScanJobStatus.FAILED
            job.completed_at = utcnow()
            job.error_message = "Queued job lost after retries exhausted"
            job.progress_state = "Failed"
            add_event(db, job.id, "job_failed", job.error_message, commit=False)
            failed += 1
    db.commit()
    return requeued, failed
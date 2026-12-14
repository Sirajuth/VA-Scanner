"""PostgreSQL-authoritative admission control for scanner jobs.

The job row itself is the reservation. A job holds a slot from the moment it
is reserved (``QUEUED``) until it reaches a terminal state (``COMPLETED`` /
``FAILED`` / ``CANCELLED``); there is no in-memory counter to leak. Because the
reservation is a state transition of a persisted row:

* a crashed worker leaves a ``RUNNING`` row that ``reconcile_stale_jobs``
  requeues (the slot stays held, so nothing is ever over-admitted),
* a retry re-uses the same row,
* a cancellation releases the slot through the terminal transition,
* a duplicate dispatch is a no-op because the row already holds the slot.

Reservations are serialized with a short transaction-scoped PostgreSQL
advisory lock, so two dispatchers can never both observe headroom and
over-submit. The lock is released by the surrounding commit/rollback; no
worker ever sleeps or blocks waiting for a slot -- a job without capacity
simply stays in the outbox and is reconsidered on the next dispatcher tick.
"""

from __future__ import annotations

import uuid
from typing import Dict, Optional, Tuple

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.config import settings
from app.models.scan import ScanJob, ScanJobStatus

# One cluster-wide lock for all admission decisions ("VAPS").
ADMISSION_LOCK_KEY = 0x56415053

# A job occupies capacity from reservation until it is terminal.
SLOT_HOLDING_STATUSES = (ScanJobStatus.QUEUED, ScanJobStatus.RUNNING)

# Dispatch states that mean "the Celery message was never accepted".
UNDISPATCHED_STATES = ("pending_dispatch", "dispatch_failed", "local")


def global_limit() -> int:
    """Maximum number of scan jobs that may hold a slot at the same time."""

    return max(1, int(settings.MAX_ACTIVE_TARGETS))


def scanner_limit(scanner_type: str) -> int:
    """Per-scanner concurrency limit (unknown scanners get a single slot)."""

    limits = {
        "nmap": int(settings.NMAP_WORKER_CONCURRENCY),
        "nuclei": int(settings.NUCLEI_WORKER_CONCURRENCY),
        "zap": int(settings.ZAP_WORKER_CONCURRENCY),
    }
    return max(1, limits.get((scanner_type or "").lower(), 1))


def active_counts(
    db: Session, *, exclude_job_id: Optional[uuid.UUID] = None
) -> Tuple[int, Dict[str, int]]:
    """Return ``(total, per_scanner)`` jobs currently holding a slot."""

    statement = (
        select(ScanJob.scanner_type, func.count(ScanJob.id))
        .where(ScanJob.status.in_(SLOT_HOLDING_STATUSES))
        .group_by(ScanJob.scanner_type)
    )
    if exclude_job_id is not None:
        statement = statement.where(ScanJob.id != exclude_job_id)
    per_scanner = {
        str(scanner): int(count) for scanner, count in db.execute(statement).all()
    }
    return sum(per_scanner.values()), per_scanner


def has_capacity(db: Session, job: ScanJob) -> bool:
    """Return True if ``job`` could be admitted right now (read-only check)."""

    total, per_scanner = active_counts(db, exclude_job_id=job.id)
    return (
        total < global_limit()
        and per_scanner.get(job.scanner_type, 0) < scanner_limit(job.scanner_type)
    )


def _lock(db: Session) -> None:
    """Take the admission advisory lock for the rest of the transaction."""

    db.execute(
        text("SELECT pg_advisory_xact_lock(:key)"),
        {"key": ADMISSION_LOCK_KEY},
    )


def reserve_slot(db: Session, job: ScanJob) -> bool:
    """Reserve a slot for ``job``; return True when it may be dispatched now.

    Atomic and idempotent. A ``PENDING`` job is moved to ``QUEUED`` only when
    both the global and the per-scanner limits have headroom. A job that
    already holds a slot returns True only if its Celery message has not been
    accepted yet, so a duplicate dispatcher never sends the same task twice.

    The caller commits (releasing the advisory lock). The caller must NOT
    sleep or retry inside the worker: no capacity simply means the job stays
    in the outbox for the next dispatcher tick.
    """

    _lock(db)
    # Re-read inside the lock: another dispatcher may have changed the row.
    db.refresh(job)

    if job.status in SLOT_HOLDING_STATUSES:
        return job.dispatch_state in UNDISPATCHED_STATES
    if job.status != ScanJobStatus.PENDING:
        return False
    if job.cancel_requested:
        return False

    total, per_scanner = active_counts(db, exclude_job_id=job.id)
    if total >= global_limit():
        return False
    if per_scanner.get(job.scanner_type, 0) >= scanner_limit(job.scanner_type):
        return False

    job.status = ScanJobStatus.QUEUED
    job.queued_at = job.queued_at or func.now()
    job.progress_state = "Queued"
    db.flush()
    return True


def release_slot(db: Session, job: ScanJob, *, reason: str) -> None:
    """Return a reserved-but-unsent job to the outbox without losing capacity.

    The job keeps its ``QUEUED`` status (and therefore its slot) so the
    dispatcher retries the broker send instead of a second job being admitted
    into the same capacity. Only a terminal transition actually frees a slot.
    """

    job.dispatch_state = "dispatch_failed"
    job.error_message = reason
    db.flush()


def describe_limits() -> Dict[str, int]:
    """Expose the enforced limits (queue stats / API)."""

    return {
        "max_active_targets": global_limit(),
        "nmap": scanner_limit("nmap"),
        "nuclei": scanner_limit("nuclei"),
        "zap": scanner_limit("zap"),
    }

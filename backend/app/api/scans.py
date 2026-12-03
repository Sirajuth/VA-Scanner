"""Scan job orchestration endpoints (Phase 3)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from uuid import UUID
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.errors import api_error, not_found
from app.config import settings
from app.db.session import SessionLocal
from app.models.campaign import AssessmentCampaign, CampaignStatus, CampaignTarget
from app.models.scan import ScanJob, ScanJobStatus
from app.schemas.scan import (
    CampaignProgressResponse,
    CampaignScanStart,
    QueueStatsResponse,
    ScanJobCreate,
    ScanJobDetailResponse,
    ScanJobResponse,
)
from app.services.dispatch_service import dispatch_job, recover_pending_dispatches
from app.services.nmap_service import create_nmap_job, validate_scan_request
from app.services.queue_service import (
    add_event,
    create_job,
    get_job_events,
    mark_queued,
    reconcile_stale_jobs,
    request_cancellation,
)

router = APIRouter(prefix="/scans", tags=["scans"])


def _get_db() -> Session:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.post(
    "",
    response_model=ScanJobResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_scan_job(
    payload: ScanJobCreate, db: Session = Depends(_get_db)
) -> ScanJobResponse:
    """Create a persistent scan job in PENDING state without dispatching."""

    if payload.scanner_type.strip().lower() == "nmap":
        campaign_target = db.get(CampaignTarget, payload.campaign_target_id)
        if campaign_target is None:
            raise not_found("Campaign target")
        prepared, errors = validate_scan_request(
            campaign_target,
            payload.profile,
            payload.config,
            payload.authorization_acknowledged,
        )
        if prepared is None:
            raise api_error(422, "; ".join(errors))
        job = create_nmap_job(db, prepared, actor="api")
        return ScanJobResponse.model_validate(job, from_attributes=True)

    job = create_job(
        db,
        campaign_target_id=payload.campaign_target_id,
        scanner_type=payload.scanner_type,
        profile=payload.profile,
        config=payload.config,
    )
    return ScanJobResponse.model_validate(job, from_attributes=True)


@router.post(
    "/{job_id}/dispatch",
    response_model=ScanJobResponse,
)
def dispatch_scan_job(
    job_id: UUID, db: Session = Depends(_get_db)
) -> ScanJobResponse:
    """Dispatch a pending job to Celery via the transactional outbox."""

    job = db.get(ScanJob, job_id)
    if job is None:
        raise not_found("Scan job")
    if job.status != ScanJobStatus.PENDING:
        raise api_error(
            409,
            f"Job {job_id} is not pending (status={job.status}); cannot dispatch",
        )
    from app.workers.celery_app import app as celery_app

    ok = dispatch_job(db, job, celery_app=celery_app)
    if not ok:
        raise api_error(503, "Dispatch to Celery failed; job remains recoverable")
    db.refresh(job)
    return ScanJobResponse.model_validate(job, from_attributes=True)


@router.post(
    "/{job_id}/execute",
    response_model=ScanJobResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_and_dispatch_scan_job(
    job_id: UUID,
    payload: ScanJobCreate,
    db: Session = Depends(_get_db),
) -> ScanJobResponse:
    """Create and immediately dispatch a scan job."""

    if payload.scanner_type.strip().lower() == "nmap":
        campaign_target = db.get(CampaignTarget, payload.campaign_target_id)
        if campaign_target is None:
            raise not_found("Campaign target")
        prepared, errors = validate_scan_request(
            campaign_target,
            payload.profile,
            payload.config,
            payload.authorization_acknowledged,
        )
        if prepared is None:
            raise api_error(422, "; ".join(errors))
        job = create_nmap_job(db, prepared, actor="api")
        from app.workers.celery_app import app as celery_app

        if not dispatch_job(db, job, celery_app=celery_app):
            raise api_error(503, "Dispatch failed; the job remains recoverable")
        db.refresh(job)
        return ScanJobResponse.model_validate(job, from_attributes=True)

    job = create_job(
        db,
        campaign_target_id=payload.campaign_target_id,
        scanner_type=payload.scanner_type,
        profile=payload.profile,
        config=payload.config,
    )
    from app.workers.celery_app import app as celery_app

    ok = dispatch_job(db, job, celery_app=celery_app)
    if not ok:
        raise api_error(503, "Dispatch failed; job is recoverable")
    db.refresh(job)
    return ScanJobResponse.model_validate(job, from_attributes=True)


@router.get("", response_model=List[ScanJobResponse])
def list_scan_jobs(
    db: Session = Depends(_get_db),
    campaign_id: Optional[UUID] = Query(None, description="Filter by campaign id"),
    scanner_type: Optional[str] = Query(None, max_length=64),
    status: Optional[str] = Query(None, max_length=32),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> List[ScanJobResponse]:
    """List scan jobs with optional filtering, pagination."""

    statement = select(ScanJob)
    if campaign_id:
        statement = statement.join(CampaignTarget).where(CampaignTarget.campaign_id == campaign_id)
    if scanner_type:
        statement = statement.where(ScanJob.scanner_type == scanner_type)
    if status:
        statement = statement.where(ScanJob.status == status)
    statement = statement.order_by(ScanJob.created_at.desc()).offset(offset).limit(limit)
    rows = list(db.scalars(statement))
    return [ScanJobResponse.model_validate(r, from_attributes=True) for r in rows]


@router.get("/queue", response_model=List[ScanJobResponse])
def list_scan_queue(
    db: Session = Depends(_get_db),
    status: Optional[str] = Query(None, max_length=32),
    campaign_id: Optional[UUID] = Query(None),
    scanner_type: Optional[str] = Query(None, max_length=64),
    target_id: Optional[UUID] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> List[ScanJobResponse]:
    """List jobs in queue with filters and pagination."""

    statement = select(ScanJob)
    if status:
        statement = statement.where(ScanJob.status == status)
    if campaign_id:
        statement = statement.join(CampaignTarget).where(CampaignTarget.campaign_id == campaign_id)
    if scanner_type:
        statement = statement.where(ScanJob.scanner_type == scanner_type)
    if target_id:
        statement = statement.where(ScanJob.campaign_target_id == target_id)
    statement = statement.order_by(ScanJob.created_at.desc()).offset(offset).limit(limit)
    rows = list(db.scalars(statement))
    return [ScanJobResponse.model_validate(r, from_attributes=True) for r in rows]


@router.get("/queue/stats", response_model=QueueStatsResponse)
def queue_stats(db: Session = Depends(_get_db)) -> QueueStatsResponse:
    """Return queue statistics."""

    total = int(db.scalar(select(func.count(ScanJob.id))) or 0)
    counts: Dict[str, int] = {}
    for s in ScanJobStatus.STATUSES:
        counts[s] = int(
            db.scalar(select(func.count(ScanJob.id)).where(ScanJob.status == s)) or 0
        )
    active = counts.get(ScanJobStatus.RUNNING, 0) + counts.get(ScanJobStatus.QUEUED, 0)
    return QueueStatsResponse(
        total=total,
        pending=counts.get(ScanJobStatus.PENDING, 0),
        queued=counts.get(ScanJobStatus.QUEUED, 0),
        running=counts.get(ScanJobStatus.RUNNING, 0),
        completed=counts.get(ScanJobStatus.COMPLETED, 0),
        failed=counts.get(ScanJobStatus.FAILED, 0),
        cancelled=counts.get(ScanJobStatus.CANCELLED, 0),
        max_active=int(settings.MAX_ACTIVE_TARGETS),
        active_count=active,
    )


@router.get("/campaigns/{campaign_id}/progress", response_model=CampaignProgressResponse)
def campaign_progress(
    campaign_id: UUID, db: Session = Depends(_get_db)
) -> CampaignProgressResponse:
    """Return campaign-level job progress."""

    campaign = db.get(AssessmentCampaign, campaign_id)
    if campaign is None:
        raise not_found("Campaign")
    targets = campaign.targets
    total_targets = len(targets)
    jobs = list(
        db.scalars(
            select(ScanJob).where(
                ScanJob.campaign_target_id.in_([t.id for t in targets])
                if targets
                else False
            )
        )
    )
    total_jobs = len(jobs)
    status_counts: Dict[str, int] = {}
    for s in ScanJobStatus.STATUSES:
        status_counts[s] = 0
    for job in jobs:
        status_counts[job.status] = status_counts.get(job.status, 0) + 1
    terminal = (
        status_counts.get(ScanJobStatus.COMPLETED, 0)
        + status_counts.get(ScanJobStatus.FAILED, 0)
        + status_counts.get(ScanJobStatus.CANCELLED, 0)
    )
    progress = round(100.0 * terminal / total_jobs, 2) if total_jobs else 0.0
    return CampaignProgressResponse(
        campaign_id=campaign_id,
        status=campaign.status,
        total_targets=total_targets,
        total_jobs=total_jobs,
        pending=status_counts.get(ScanJobStatus.PENDING, 0),
        queued=status_counts.get(ScanJobStatus.QUEUED, 0),
        running=status_counts.get(ScanJobStatus.RUNNING, 0),
        completed=status_counts.get(ScanJobStatus.COMPLETED, 0),
        failed=status_counts.get(ScanJobStatus.FAILED, 0),
        cancelled=status_counts.get(ScanJobStatus.CANCELLED, 0),
        progress_percent=progress,
        started_at=campaign.started_at,
        completed_at=campaign.completed_at,
        cancelled_at=campaign.cancelled_at,
    )


@router.post("/campaigns/{campaign_id}/start")
def start_campaign_scan(
    campaign_id: UUID,
    payload: CampaignScanStart,
    db: Session = Depends(_get_db),
) -> Dict[str, Any]:
    """Start scan execution for all eligible targets of a campaign."""

    campaign = db.get(AssessmentCampaign, campaign_id)
    if campaign is None:
        raise not_found("Campaign")
    if campaign.status not in {CampaignStatus.DRAFT, CampaignStatus.CANCELLED}:
        raise api_error(
            409,
            f"Campaign {campaign_id} cannot start scanning (status={campaign.status})",
        )

    campaign.status = CampaignStatus.QUEUED
    campaign.started_at = datetime.now(timezone.utc)

    dispatched = 0
    if payload.scanner_type.strip().lower() == "nmap":
        prepared_jobs = []
        target_errors = []
        for target in campaign.targets:
            prepared, errors = validate_scan_request(
                target,
                payload.profile,
                payload.config,
                payload.authorization_acknowledged,
            )
            if prepared is None:
                target_errors.append(f"{target.target}: " + "; ".join(errors))
            else:
                prepared_jobs.append(prepared)
        if target_errors:
            db.rollback()
            raise api_error(
                422, "Nmap scan rejected for: " + " | ".join(target_errors)
            )
        for prepared in prepared_jobs:
            create_nmap_job(db, prepared, actor="campaign")
            dispatched += 1
    else:
        for target in campaign.targets:
            job = create_job(
                db,
                campaign_target_id=target.id,
                scanner_type=payload.scanner_type,
                profile=payload.profile,
                config=payload.config,
            )
            # Transactional outbox: persist jobs as pending_dispatch; the periodic
            # dispatcher submits them to Celery only while slots have headroom.
            job.dispatch_state = "pending_dispatch"
            add_event(db, job.id, "dispatch_pending", "Queued in outbox for dispatch")
            dispatched += 1

    db.commit()
    db.refresh(campaign)
    return {
        "campaign_id": str(campaign_id),
        "status": campaign.status,
        "total_targets": len(campaign.targets),
        "jobs_dispatched": dispatched,
    }


@router.post("/campaigns/{campaign_id}/cancel")
def cancel_campaign_scan(
    campaign_id: UUID, db: Session = Depends(_get_db)
) -> Dict[str, Any]:
    """Cancel all pending/queued/running jobs of a campaign."""

    campaign = db.get(AssessmentCampaign, campaign_id)
    if campaign is None:
        raise not_found("Campaign")

    jobs = list(
        db.scalars(
            select(ScanJob).join(
                CampaignTarget,
            ).where(
                CampaignTarget.campaign_id
                == campaign_id,
                ScanJob.status.in_(
                    [ScanJobStatus.PENDING, ScanJobStatus.QUEUED, ScanJobStatus.RUNNING]
                ),
            )
        )
    )

    cancelled = 0
    for job in jobs:
        request_cancellation(db, job.id)
        cancelled += 1

    campaign.status = CampaignStatus.CANCELLED
    campaign.cancelled_at = datetime.now(timezone.utc)
    db.commit()

    return {"campaign_id": str(campaign_id), "status": "cancelled", "jobs_cancelled": cancelled}


@router.post("/campaigns/{campaign_id}/execute")
def execute_campaign_alias(
    campaign_id: UUID,
    payload: CampaignScanStart,
    db: Session = Depends(_get_db),
) -> Dict[str, Any]:
    """Alias endpoint for starting campaign scan execution."""

    return start_campaign_scan(campaign_id, payload, db)


@router.post("/reconcile")
def reconcile_jobs(db: Session = Depends(_get_db)) -> Dict[str, Any]:
    """Manually trigger reconciliation of stale jobs."""

    requeued, failed = reconcile_stale_jobs(db)
    recovered = recover_pending_dispatches(db)
    return {
        "status": "ok",
        "requeued": requeued,
        "failed": failed,
        "dispatch_recovered": recovered,
    }


@router.get("/{job_id}", response_model=ScanJobDetailResponse)
def get_scan_job(job_id: UUID, db: Session = Depends(_get_db)) -> ScanJobDetailResponse:
    """Return a scan job with its events."""

    job = db.get(ScanJob, job_id)
    if job is None:
        raise not_found("Scan job")
    payload = ScanJobResponse.model_validate(job, from_attributes=True)
    events = [
        {
            "id": str(e.id),
            "event_type": e.event_type,
            "message": e.message,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in job.events
    ]
    return ScanJobDetailResponse(**payload.model_dump(), events=events)


@router.get("/events/{job_id}", response_model=List[dict[str, Any]])
def list_scan_events(
    job_id: UUID, db: Session = Depends(_get_db)
) -> List[dict[str, Any]]:
    """Retrieve event history for a job."""

    job = db.get(ScanJob, job_id)
    if job is None:
        raise not_found("Scan job")
    events = get_job_events(db, job_id)
    return [
        {
            "id": str(e.id),
            "event_type": e.event_type,
            "message": e.message,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in events
    ]


@router.post("/{job_id}/cancel")
def cancel_scan_job(
    job_id: UUID, db: Session = Depends(_get_db)
) -> Dict[str, Any]:
    """Request cancellation of a job."""

    job = request_cancellation(db, job_id)
    return {"status": job.status, "scan_job_id": str(job.id)}


@router.post("/{job_id}/retry")
def retry_scan_job(
    job_id: UUID, db: Session = Depends(_get_db)
) -> Dict[str, Any]:
    """Schedule retry of a failed job."""

    job = db.get(ScanJob, job_id)
    if job is None:
        raise not_found("Scan job")
    if job.status != ScanJobStatus.FAILED:
        raise api_error(409, f"Job {job_id} is not failed")
    from app.workers.scan_tasks import retry_job_task

    result = retry_job_task.delay(str(job_id))
    return {
        "status": "retry_scheduled",
        "scan_job_id": str(job_id),
        "celery_task_id": result.id,
    }


"""Scan job orchestration endpoints (Phase 3)."""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any, Dict, List, Optional
from uuid import UUID
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.errors import api_error, conflict, not_found
from app.api.auth_deps import Principal, get_current_principal
from app.config import settings
from app.db.session import get_db
from app.models.asset import Asset
from app.models.campaign import (
    AssessmentCampaign,
    CampaignStatus,
    CampaignTarget,
    TargetStatus,
)
from app.models.finding import Finding
from app.models.report import AuditLog
from app.models.scan import ScanJob, ScanJobStatus
from app.schemas.scan import (
    CampaignProgressResponse,
    CampaignScanStart,
    AssessmentStart,
    AssessmentTargetPreview,
    IndividualAssessmentArchive,
    IndividualAssessmentRun,
    IndividualAssessmentUpdate,
    QueueStatsResponse,
    ScanJobCreate,
    ScanJobDetailResponse,
    ScanJobResponse,
)
from app.services.dispatch_service import (
    UnauthorizedDispatchError,
    dispatch_job,
    recover_pending_dispatches,
)
from app.services.nmap_service import create_nmap_job, validate_scan_request
from app.services.queue_service import (
    add_event,
    create_job,
    get_job_events,
    mark_queued,
    reconcile_stale_jobs,
    request_cancellation,
)
from app.services import admission_service
from app.services import scan_orchestration as orchestration
from app.services import finding_detections
from app.services.validators import (
    AUTHORIZATION_REQUIRED_MESSAGE,
    require_scan_authorization,
)
from app.services.scan_orchestration import (
    create_jobs_for_plan,
    describe_scan_job,
    determine_applicable_scanners,
)

router = APIRouter(prefix="/scans", tags=["scans"])

# Special scanner_type value meaning "decide per target".
COMBINED = "combined"

logger = logging.getLogger(__name__)




def _serialize_job(job: ScanJob, db: Session) -> ScanJobResponse:
    """Serialize a job including its computed display metadata."""

    data = ScanJobResponse.model_validate(job, from_attributes=True)
    meta = describe_scan_job(db, job)
    # campaign_id is described as a string; coerce back to UUID so the response
    # schema serializes it without a pydantic coercion warning.
    if meta.get("campaign_id") is not None:
        try:
            meta["campaign_id"] = UUID(meta["campaign_id"])
        except (ValueError, TypeError):
            pass
    return data.model_copy(update=meta)


@router.post(
    "",
    response_model=ScanJobResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_scan_job(
    payload: ScanJobCreate, db: Session = Depends(get_db)
) -> ScanJobResponse:
    """Create a persistent scan job in PENDING state without dispatching."""
    require_scan_authorization(payload.authorization_acknowledged)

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

    jobs, errors = create_jobs_for_plan(
        db,
        campaign_target_id=str(payload.campaign_target_id),
        scanners=[payload.scanner_type.strip().lower()],
        profile=payload.profile,
        config=payload.config,
        authorization_acknowledged=payload.authorization_acknowledged,
        actor="api",
        dispatch=False,
    )
    if not jobs:
        db.rollback()
        raise api_error(
            422,
            errors[0] if errors else "The scan job could not be created",
        )
    job = jobs[0]
    return ScanJobResponse.model_validate(job, from_attributes=True)


@router.post(
    "/{job_id}/dispatch",
    response_model=ScanJobResponse,
)
def dispatch_scan_job(
    job_id: UUID, db: Session = Depends(get_db)
) -> ScanJobResponse:
    """Dispatch a pending job to Celery via the transactional outbox."""

    job = db.get(ScanJob, job_id)
    if job is None:
        raise not_found("Scan job")
    if job.authorization_acknowledged is not True:
        raise api_error(422, AUTHORIZATION_REQUIRED_MESSAGE)
    if job.status not in {ScanJobStatus.PENDING, ScanJobStatus.QUEUED}:
        raise api_error(
            409,
            f"Job {job_id} cannot be dispatched in status={job.status}",
        )
    from app.workers.celery_app import app as celery_app

    try:
        ok = dispatch_job(db, job, celery_app=celery_app)
    except UnauthorizedDispatchError:
        raise api_error(422, AUTHORIZATION_REQUIRED_MESSAGE)
    if not ok:
        db.refresh(job)
        if job.status == ScanJobStatus.QUEUED:
            # Slot reserved but the broker send failed: it will be retried.
            raise api_error(503, "Dispatch to Celery failed; job remains recoverable")
        # No scanner slot: the job stays in the outbox for the dispatcher.
        raise api_error(
            429,
            "Scanner capacity is full; the job stays queued in the outbox "
            "and will be dispatched automatically",
        )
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
    db: Session = Depends(get_db),
) -> ScanJobResponse:
    """Create and immediately dispatch a scan job."""
    require_scan_authorization(payload.authorization_acknowledged)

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

        try:
            dispatched = dispatch_job(db, job, celery_app=celery_app)
        except UnauthorizedDispatchError:
            raise api_error(422, AUTHORIZATION_REQUIRED_MESSAGE)
        if not dispatched:
            raise api_error(503, "Dispatch failed; the job remains recoverable")
        db.refresh(job)
        return ScanJobResponse.model_validate(job, from_attributes=True)

    jobs, errors = create_jobs_for_plan(
        db,
        campaign_target_id=str(payload.campaign_target_id),
        scanners=[payload.scanner_type.strip().lower()],
        profile=payload.profile,
        config=payload.config,
        authorization_acknowledged=payload.authorization_acknowledged,
        actor="api",
        dispatch=True,
    )
    if not jobs:
        db.rollback()
        raise api_error(
            422,
            errors[0] if errors else "The scan job could not be created",
        )
    job = jobs[0]
    db.refresh(job)
    return ScanJobResponse.model_validate(job, from_attributes=True)


@router.get("", response_model=List[ScanJobResponse])
def list_scan_jobs(
    db: Session = Depends(get_db),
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
    return [_serialize_job(r, db) for r in rows]


@router.get("/queue", response_model=List[ScanJobResponse])
def list_scan_queue(
    db: Session = Depends(get_db),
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
    return [_serialize_job(r, db) for r in rows]


@router.get("/queue/stats", response_model=QueueStatsResponse)
def queue_stats(db: Session = Depends(get_db)) -> QueueStatsResponse:
    """Return queue statistics."""

    total = int(db.scalar(select(func.count(ScanJob.id))) or 0)
    counts: Dict[str, int] = {}
    for s in ScanJobStatus.STATUSES:
        counts[s] = int(
            db.scalar(select(func.count(ScanJob.id)).where(ScanJob.status == s)) or 0
        )
    # A slot is held from reservation (QUEUED) until the job is terminal, so
    # the active count is exactly what admission control enforces.
    active = counts.get(ScanJobStatus.RUNNING, 0) + counts.get(ScanJobStatus.QUEUED, 0)
    return QueueStatsResponse(
        total=total,
        pending=counts.get(ScanJobStatus.PENDING, 0),
        queued=counts.get(ScanJobStatus.QUEUED, 0),
        running=counts.get(ScanJobStatus.RUNNING, 0),
        completed=counts.get(ScanJobStatus.COMPLETED, 0),
        failed=counts.get(ScanJobStatus.FAILED, 0),
        cancelled=counts.get(ScanJobStatus.CANCELLED, 0),
        max_active=admission_service.global_limit(),
        active_count=active,
    )


@router.get("/dashboard")
def scan_dashboard(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Aggregate, real-data overview for the operational dashboard.

    All figures are computed from persisted rows (never hardcoded or simulated).
    The 14-day trend buckets real job/finding timestamps, so days with no
    activity are legitimately zero rather than fabricated.
    """

    job_counts: Dict[str, int] = {}
    for s in ScanJobStatus.STATUSES:
        job_counts[s] = int(
            db.scalar(select(func.count(ScanJob.id)).where(ScanJob.status == s)) or 0
        )
    total_jobs = int(db.scalar(select(func.count(ScanJob.id))) or 0)

    severity_distribution: Dict[str, int] = {}
    for sev in ("critical", "high", "medium", "low", "informational"):
        severity_distribution[sev] = int(
            db.scalar(select(func.count(Finding.id)).where(Finding.severity == sev)) or 0
        )
    total_findings = int(db.scalar(select(func.count(Finding.id))) or 0)

    total_assets = int(db.scalar(select(func.count(Asset.id))) or 0)
    # Synthetic individual-assessment containers are not user campaigns.
    total_campaigns = int(
        db.scalar(
            select(func.count(AssessmentCampaign.id)).where(
                AssessmentCampaign.name.notin_(
                    list(orchestration.ADHOC_CAMPAIGN_NAMES)
                )
            )
        )
        or 0
    )

    recent_jobs: List[Dict[str, Any]] = []
    for job in db.scalars(
        select(ScanJob).order_by(ScanJob.created_at.desc()).limit(10)
    ):
        meta = describe_scan_job(db, job)
        recent_jobs.append(
            {
                "id": str(job.id),
                "scanner_type": job.scanner_type,
                "scanner_label": meta.get("scanner_label") or job.scanner_type,
                "status": job.status,
                "display_name": meta.get("display_name") or meta.get("assessment_name"),
                "target": meta.get("target"),
                "progress_state": job.progress_state,
                "created_at": job.created_at.isoformat() if job.created_at else None,
            }
        )

    recent_campaigns: List[Dict[str, Any]] = []
    for c in db.scalars(
        select(AssessmentCampaign)
        .where(AssessmentCampaign.name.notin_(list(orchestration.ADHOC_CAMPAIGN_NAMES)))
        .order_by(AssessmentCampaign.created_at.desc())
        .limit(5)
    ):
        recent_campaigns.append(
            {
                "id": str(c.id),
                "name": c.name,
                "assessment_type": c.assessment_type,
                "status": c.status,
                "target_count": len(c.targets),
                "created_at": c.created_at.isoformat() if c.created_at else None,
            }
        )

    # --- 14-day trend from real timestamps -----------------------------------
    now = datetime.now(timezone.utc)
    trend: List[Dict[str, Any]] = []
    for offset in range(13, -1, -1):
        day = (now - timedelta(days=offset)).date()
        day_start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
        day_end = day_start + timedelta(days=1)
        scans_count = int(
            db.scalar(
                select(func.count(ScanJob.id)).where(
                    ScanJob.created_at >= day_start,
                    ScanJob.created_at < day_end,
                )
            )
            or 0
        )
        findings_count = int(
            db.scalar(
                select(func.count(Finding.id)).where(
                    Finding.created_at >= day_start,
                    Finding.created_at < day_end,
                )
            )
            or 0
        )
        trend.append(
            {
                "date": day.isoformat(),
                "scans": scans_count,
                "findings": findings_count,
            }
        )

    return {
        "assets": {"total": total_assets},
        "campaigns": {"total": total_campaigns},
        "jobs": {"total": total_jobs, **job_counts},
        "findings": {"total": total_findings, "severity": severity_distribution},
        "recent_jobs": recent_jobs,
        "recent_campaigns": recent_campaigns,
        "trend": trend,
    }


@router.get("/campaigns/{campaign_id}/progress", response_model=CampaignProgressResponse)
def campaign_progress(
    campaign_id: UUID, db: Session = Depends(get_db)
) -> CampaignProgressResponse:
    """Return campaign-level job progress."""

    campaign = db.get(AssessmentCampaign, campaign_id)
    if campaign is None:
        raise not_found("Campaign")
    targets = sorted(campaign.targets, key=lambda t: (t.position, t.created_at))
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


@router.get("/campaigns/{campaign_id}/detail")
def campaign_progress_detail(
    campaign_id: UUID, db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """Return campaign-wide progress plus per-target and per-scanner status.

    Complements :func:`campaign_progress` with the target/scanner breakdown the
    campaign detail view needs. Reuses the same authoritative ScanJob rows; no
    new state is stored.
    """

    campaign = db.get(AssessmentCampaign, campaign_id)
    if campaign is None:
        raise not_found("Campaign")

    targets = sorted(campaign.targets, key=lambda t: (t.position, t.created_at))
    target_ids = [t.id for t in targets]
    jobs_by_target: Dict[UUID, List[ScanJob]] = {tid: [] for tid in target_ids}
    if target_ids:
        for job in db.scalars(
            select(ScanJob).where(ScanJob.campaign_target_id.in_(target_ids))
        ):
            jobs_by_target.setdefault(job.campaign_target_id, []).append(job)

    def _counts_for(jobs: List[ScanJob]) -> Dict[str, int]:
        counts: Dict[str, int] = {s: 0 for s in ScanJobStatus.STATUSES}
        for job in jobs:
            counts[job.status] = counts.get(job.status, 0) + 1
        return counts

    per_target = []
    all_jobs: List[ScanJob] = []
    completed_targets = 0
    for target in targets:
        jobs = sorted(jobs_by_target.get(target.id, []), key=lambda j: j.created_at)
        all_jobs.extend(jobs)
        counts = _counts_for(jobs)
        terminal = (
            counts.get(ScanJobStatus.COMPLETED, 0)
            + counts.get(ScanJobStatus.FAILED, 0)
            + counts.get(ScanJobStatus.CANCELLED, 0)
        )
        target_type, _normalized, _valid, _error = orchestration.classify_assessment_target(target.target)
        if jobs and terminal == len(jobs):
            completed_targets += 1
        per_target.append(
            {
                "target_id": str(target.id),
                "title": target.title,
                "target_type": target_type,
                "target": target.target,
                "scanners": [orchestration.scanner_label(j.scanner_type) for j in jobs],
                "status": target.status,
                "jobs": [
                    {
                        "id": str(job.id),
                        "scanner_type": job.scanner_type,
                        "scanner_label": orchestration.scanner_label(job.scanner_type),
                        "status": job.status,
                        "progress_state": job.progress_state,
                        "display_name": describe_scan_job(db, job)["display_name"],
                    }
                    for job in jobs
                ],
                "total_jobs": len(jobs),
                "finished_jobs": terminal,
                "completed": counts.get(ScanJobStatus.COMPLETED, 0),
                "failed": counts.get(ScanJobStatus.FAILED, 0),
                "cancelled": counts.get(ScanJobStatus.CANCELLED, 0),
                "active": (
                    counts.get(ScanJobStatus.QUEUED, 0)
                    + counts.get(ScanJobStatus.RUNNING, 0)
                ),
                "progress_percent": (
                    round(100.0 * terminal / len(jobs), 2) if jobs else 0.0
                ),
            }
        )

    overall = _counts_for(all_jobs)
    total_jobs = len(all_jobs)
    terminal_total = (
        overall.get(ScanJobStatus.COMPLETED, 0)
        + overall.get(ScanJobStatus.FAILED, 0)
        + overall.get(ScanJobStatus.CANCELLED, 0)
    )
    return {
        "campaign_id": str(campaign_id),
        "campaign_name": campaign.name,
        "status": campaign.status,
        "total_targets": len(targets),
        "completed_targets": completed_targets,
        "total_jobs": total_jobs,
        "progress_percent": (
            round(100.0 * terminal_total / total_jobs, 2) if total_jobs else 0.0
        ),
        "status_counts": overall,
        "targets": per_target,
    }


@router.post("/campaigns/{campaign_id}/start")
def start_campaign_scan(
    campaign_id: UUID,
    payload: CampaignScanStart,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Start scan execution for all targets of a campaign.

    Two modes:

    * ``combined`` -- for every target, determine the applicable scanners and
      create one job per applicable scanner (the campaign-wide "Run Campaign").
    * a single explicit scanner (e.g. ``nmap``/``nuclei``/``zap``/``safe_test``)
      -- preserved legacy behaviour that fans one scanner across every target.

    Jobs are persisted into the transactional outbox and drained by the periodic
    dispatcher, so the configured global and per-scanner concurrency limits are
    respected (no uncontrolled parallel execution).
    """

    campaign = db.get(AssessmentCampaign, campaign_id)
    if campaign is None:
        raise not_found("Campaign")
    if not campaign.targets:
        raise api_error(422, "Cannot run a campaign with no targets")
    if campaign.status not in {CampaignStatus.DRAFT, CampaignStatus.CANCELLED}:
        raise api_error(
            409,
            f"Campaign {campaign_id} cannot start scanning (status={campaign.status})",
        )

    requested = payload.scanner_type.strip().lower()
    combined = requested in {COMBINED, "auto", "all"}

    require_scan_authorization(payload.authorization_acknowledged)

    # Mark the campaign as queued before dispatch. On validation failure we roll
    # the whole attempt back so the campaign stays in its prior state.
    campaign.status = CampaignStatus.QUEUED
    campaign.started_at = datetime.now(timezone.utc)

    jobs_created: List[ScanJob] = []
    validation_errors: List[str] = []

    if combined:
        for target in campaign.targets:
            plan = orchestration.build_target_plan(target)
            if not plan.scanners:
                validation_errors.append(
                    f"{target.target}: no applicable scanner for this target type"
                )
                continue
            jobs, errors = create_jobs_for_plan(
                db,
                campaign_target_id=str(target.id),
                scanners=plan.scanners,
                profile=payload.profile,
                config=payload.config,
                authorization_acknowledged=payload.authorization_acknowledged,
                active_scan_confirmed=payload.active_scan_confirmed,
                actor="campaign",
                dispatch=False,  # outbox drains respecting concurrency limits
            )
            jobs_created.extend(jobs)
            for err in errors:
                validation_errors.append(f"{target.target}: {err}")
    else:
        if requested == "nmap":
            for target in campaign.targets:
                prepared, errors = validate_scan_request(
                    target,
                    payload.profile,
                    payload.config,
                    payload.authorization_acknowledged,
                )
                if prepared is None:
                    validation_errors.append(f"{target.target}: " + "; ".join(errors))
                    continue
                jobs_created.append(create_nmap_job(db, prepared, actor="campaign"))
        else:
            for target in campaign.targets:
                jobs, errors = create_jobs_for_plan(
                    db,
                    campaign_target_id=str(target.id),
                    scanners=[requested],
                    profile=payload.profile,
                    config=payload.config,
                    authorization_acknowledged=payload.authorization_acknowledged,
                    active_scan_confirmed=payload.active_scan_confirmed,
                    actor="campaign",
                    dispatch=False,  # outbox drains respecting concurrency limits
                )
                jobs_created.extend(jobs)
                for err in errors:
                    validation_errors.append(f"{target.target}: {err}")

    if validation_errors:
        db.rollback()
        raise api_error(422, "Scan rejected for: " + " | ".join(validation_errors))

    db.commit()
    db.refresh(campaign)
    return {
        "campaign_id": str(campaign_id),
        "status": campaign.status,
        "total_targets": len(campaign.targets),
        "jobs_created": len(jobs_created),
        "jobs_dispatched": len(jobs_created),
        "mode": "combined" if combined else requested,
    }


@router.post("/campaigns/{campaign_id}/cancel")
def cancel_campaign_scan(
    campaign_id: UUID, db: Session = Depends(get_db)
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
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Alias endpoint for starting campaign scan execution."""

    return start_campaign_scan(campaign_id, payload, db)


@router.post("/assess", status_code=status.HTTP_201_CREATED)
def start_individual_assessment(
    payload: AssessmentStart, db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """Start one unified assessment of a single target across applicable scanners.

    The caller supplies a target (campaign target id) or an existing asset id and
    a single intent to assess it. The platform determines which scanners apply
    based on the target type, creates one persistent job per applicable scanner,
    and aggregates them under one logical assessment. Jobs are handed to the
    existing queue/Celery infrastructure via the transactional outbox, so global
    and per-scanner concurrency limits still apply.

    ``authorization_acknowledged`` is required: it is forwarded to each scanner's
    own validation (preserving Nmap/Nuclei/ZAP authorization, SSRF and scope
    controls).
    """

    require_scan_authorization(payload.authorization_acknowledged)

    if (
        payload.campaign_target_id is None
        and payload.asset_id is None
        and payload.target
    ):
        # Manual target entered on the form (no asset registered first).
        campaign_target, error = orchestration.resolve_manual_target(
            db, target=payload.target, name=payload.name
        )
    else:
        campaign_target, error = orchestration.resolve_target_for_assessment(
            db,
            campaign_target_id=payload.campaign_target_id,
            asset_id=payload.asset_id,
        )
    if campaign_target is None:
        raise api_error(422, error or "Target not found")
    if (
        campaign_target.archived_at is not None
        and _is_individual_container(campaign_target.campaign)
    ):
        raise conflict(
            "This individual assessment is archived. Restore it before starting a new scan."
        )

    plan = orchestration.build_target_plan(campaign_target)
    if not plan.scanners:
        raise api_error(
            422,
            "No scanner is applicable to this target: "
            + "; ".join(s.reason for s in plan.skipped),
        )

    jobs, errors = create_jobs_for_plan(
        db,
        campaign_target_id=str(campaign_target.id),
        scanners=plan.scanners,
        profile=payload.profile,
        config=payload.config,
        authorization_acknowledged=payload.authorization_acknowledged,
        active_scan_confirmed=payload.active_scan_confirmed,
        actor="api",
        dispatch=True,  # immediate single assessment
    )

    if not jobs:
        # No job means there is no assessment to retrieve: the detail endpoint
        # is keyed on the campaign target and would answer 404 for the id this
        # response would have returned. Report the per-scanner reasons instead
        # of a 201 that leads to a dead assessment page.
        db.rollback()
        raise api_error(
            422,
            "Assessment could not start: "
            + ("; ".join(errors) if errors else "no scanner job was created"),
        )

    assessment_name = describe_scan_job(db, jobs[0])["assessment_name"] if jobs else ""
    # Remember the run configuration so the assessment can be edited and re-run
    # later without guessing it from the last job.
    if _is_individual_container(campaign_target.campaign):
        campaign_target.saved_profile = payload.profile
        campaign_target.saved_config_json = json.dumps(payload.config)
        db.commit()
    return {
        "assessment_name": assessment_name,
        "assessment_id": str(campaign_target.id),
        "campaign_target_id": str(campaign_target.id),
        "campaign_id": str(campaign_target.campaign_id),
        "target": campaign_target.target,
        "target_name": campaign_target.title,
        "target_type": plan.target_type,
        "scanners_selected": plan.scanners,
        "scanners_skipped": [
            {"scanner_type": s.scanner_type, "reason": s.reason} for s in plan.skipped
        ],
        "warnings": plan.warnings,
        "jobs": [
            {
                "id": str(job.id),
                "scanner_type": job.scanner_type,
                "scanner_label": orchestration.scanner_label(job.scanner_type),
                "status": job.status,
                "display_name": describe_scan_job(db, job)["display_name"],
            }
            for job in jobs
        ],
        "job_ids": [str(job.id) for job in jobs],
        "errors": errors,
    }


@router.post("/assess/preview")
def preview_assessment_target(payload: AssessmentTargetPreview) -> Dict[str, Any]:
    """Classify a raw target and report which scanners WOULD run (no job created).

    Lets the UI clearly show the detected target type and applicable scanners
    before the user starts an individual assessment. Never starts a scan.
    """

    target = payload.target.strip()
    ttype, normalized, ok, error = orchestration.classify_assessment_target(target)
    if not ok:
        return {"valid": False, "error": error, "target_type": "invalid",
                "scanners": [], "skipped": []}
    plan = determine_applicable_scanners(target)
    return {
        "valid": True,
        "error": None,
        "target": target,
        "normalized": normalized,
        "target_type": ttype,
        "scanners": [s.scanner_type for s in plan if s.applicable],
        "skipped": [
            {"scanner_type": s.scanner_type, "reason": s.reason}
            for s in plan if not s.applicable
        ],
    }



# ---------------------------------------------------------------------------
# Individual assessments — monitoring list + detail (Issue 4)
# ---------------------------------------------------------------------------

_INDIVIDUAL_ACTIVE = {ScanJobStatus.PENDING, ScanJobStatus.QUEUED, ScanJobStatus.RUNNING}


def _is_individual_container(campaign: Optional[AssessmentCampaign]) -> bool:
    """True for the synthetic campaign that holds individual assessments.

    The container is an implementation detail: it is never a user-facing
    campaign and is never shown in the campaign listing or dashboard.
    """

    return campaign is not None and campaign.name in orchestration.ADHOC_CAMPAIGN_NAMES


def _load_individual_target(
    db: Session, target_id: UUID, *, include_archived: bool = False
) -> CampaignTarget:
    """Return an individual-assessment target or raise 404.

    Only targets that belong to a synthetic container campaign qualify: a
    genuine campaign target must never be manageable through the individual
    endpoints (cross-campaign access prevention).
    """

    target = db.get(CampaignTarget, target_id)
    if target is None or not _is_individual_container(target.campaign):
        raise not_found("Individual assessment")
    if target.archived_at is not None and not include_archived:
        raise not_found("Individual assessment")
    return target


def _target_has_active_scan(db: Session, target_id: UUID, *, exclude: set | None = None) -> bool:
    """True when any non-terminal scan job exists for the target."""

    statement = select(func.count(ScanJob.id)).where(
        ScanJob.campaign_target_id == target_id,
        ScanJob.status.in_(list(_INDIVIDUAL_ACTIVE)),
    )
    if exclude:
        statement = statement.where(ScanJob.id.notin_(list(exclude)))
    return bool(db.scalar(statement) or 0)


def _audit(
    db: Session,
    *,
    principal: Optional[Principal],
    action: str,
    target: CampaignTarget,
    detail: Dict[str, Any],
) -> None:
    """Record an audit-log entry for an individual-assessment operation."""

    db.add(
        AuditLog(
            actor_id=principal.user_id if principal else None,
            action=action,
            resource_type="individual_assessment",
            resource_id=str(target.id),
            detail=json.dumps(detail, default=str),
        )
    )


def _config_fingerprint(profile: str, config: Optional[Dict[str, Any]]) -> str:
    """Stable identity of a run configuration (order-independent)."""

    payload = json.dumps(
        {"profile": profile, "config": config or {}}, sort_keys=True, default=str
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def _individual_saved_config(target: CampaignTarget) -> Dict[str, Any]:
    """The saved run configuration of an assessment (never guessed)."""

    try:
        config = json.loads(target.saved_config_json) if target.saved_config_json else {}
    except (TypeError, ValueError):
        config = {}
    return {
        "profile": target.saved_profile or "quick",
        "config": config if isinstance(config, dict) else {},
    }


def _latest_jobs_per_scanner(jobs: List[ScanJob]) -> List[ScanJob]:
    """Return the most recent job per scanner_type (re-runs replace older rows)."""

    latest: Dict[str, ScanJob] = {}
    for job in sorted(jobs, key=lambda j: j.created_at):
        latest[job.scanner_type] = job
    return list(latest.values())


def _aggregate_status(statuses: List[str]) -> str:
    """Collapse per-scanner statuses into one overall assessment status."""

    if ScanJobStatus.RUNNING in statuses:
        return ScanJobStatus.RUNNING
    if ScanJobStatus.QUEUED in statuses:
        return ScanJobStatus.QUEUED
    if ScanJobStatus.PENDING in statuses:
        return ScanJobStatus.PENDING
    if not statuses:
        return "pending"
    if all(s == ScanJobStatus.COMPLETED for s in statuses):
        return ScanJobStatus.COMPLETED
    if any(s == ScanJobStatus.FAILED for s in statuses):
        return ScanJobStatus.FAILED
    if any(s == ScanJobStatus.CANCELLED for s in statuses):
        return ScanJobStatus.CANCELLED
    return ScanJobStatus.COMPLETED



def _individual_summary(db: Session, target: CampaignTarget) -> Optional[Dict[str, Any]]:
    """Build one individual-assessment summary row from its latest scanner jobs."""

    jobs = list(db.scalars(select(ScanJob).where(ScanJob.campaign_target_id == target.id)))
    if not jobs:
        return None
    latest = _latest_jobs_per_scanner(jobs)
    statuses = [j.status for j in latest]
    terminal = sum(
        1 for s in statuses
        if s in (ScanJobStatus.COMPLETED, ScanJobStatus.FAILED, ScanJobStatus.CANCELLED)
    )
    ttype, _norm, _ok, _err = orchestration.classify_assessment_target(target.target)

    started_candidates = [j.started_at or j.created_at for j in latest if j.started_at or j.created_at]
    started_at = min(started_candidates) if started_candidates else None
    finished_candidates = [
        j.completed_at or j.cancelled_at
        for j in latest
        if j.completed_at or j.cancelled_at
    ]
    finished_at = max(finished_candidates) if finished_candidates else None
    elapsed_end = finished_at or datetime.now(timezone.utc)
    elapsed_seconds = (
        max(0, int((elapsed_end - started_at).total_seconds()))
        if started_at else None
    )
    latest_job_ids = [j.id for j in latest]
    # Count findings *detected by* these jobs, including findings that were
    # deduplicated against an older scan (their scan_job_id points at the first
    # detection, but this assessment detected them again).
    findings_count = len(finding_detections.finding_ids_for_jobs(db, latest_job_ids))
    overall = _aggregate_status(statuses)
    saved = _individual_saved_config(target)
    has_active_scan = any(j.status in _INDIVIDUAL_ACTIVE for j in jobs)

    return {
        "assessment_id": str(target.id),
        "assessment_name": f"Individual assessment — {target.title}",
        "target_id": str(target.id),
        "target_name": target.title,
        "target": target.target,
        "target_type": ttype,
        "campaign_id": str(target.campaign_id),
        "asset_id": str(target.asset_id) if target.asset_id else None,
        "status": overall,
        "started_at": started_at.isoformat() if started_at else None,
        "completed_at": finished_at.isoformat() if finished_at else None,
        "elapsed_seconds": elapsed_seconds,
        "finished_jobs": terminal,
        "total_jobs": len(statuses),
        "progress_percent": (
            round(100.0 * terminal / len(statuses), 1) if statuses else 0.0
        ),
        "findings_count": findings_count,
        "scanners": [
            {
                "scanner_type": j.scanner_type,
                "scanner_label": orchestration.scanner_label(j.scanner_type),
                "job_id": str(j.id),
                "status": j.status,
                "progress_state": j.progress_state,
                "started_at": j.started_at.isoformat() if j.started_at else None,
                "completed_at": j.completed_at.isoformat() if j.completed_at else None,
                # Real failure reason from the job, so a failed scanner is not
                # shown as a bare red badge with no explanation.
                "error_message": j.error_message,
            }
            for j in latest
        ],
        "can_cancel": overall in _INDIVIDUAL_ACTIVE,
        # --- management metadata (edit / archive / run-again) ---
        "archived_at": target.archived_at.isoformat() if target.archived_at else None,
        "archive_reason": target.archive_reason,
        "has_active_scan": has_active_scan,
        "can_edit": not has_active_scan and target.archived_at is None,
        "can_rerun": not has_active_scan and target.archived_at is None,
        "can_archive": not has_active_scan and target.archived_at is None,
        "saved_profile": saved["profile"],
        "saved_config": saved["config"],
    }


@router.get("/individual")
def list_individual_assessments(
    db: Session = Depends(get_db),
    include_archived: bool = Query(False),
) -> List[Dict[str, Any]]:
    """List individual assessments with per-scanner progress derived from real jobs.

    Archived assessments are hidden from the active listing (they remain
    retrievable by id and with ``include_archived=true``).
    """

    adhoc = list(
        db.scalars(
            select(AssessmentCampaign).where(
                AssessmentCampaign.name.in_(list(orchestration.ADHOC_CAMPAIGN_NAMES))
            )
        )
    )
    if not adhoc:
        return []
    campaign_ids = [c.id for c in adhoc]
    statement = select(CampaignTarget).where(
        CampaignTarget.campaign_id.in_(campaign_ids)
    )
    if not include_archived:
        statement = statement.where(CampaignTarget.archived_at.is_(None))
    targets = list(
        db.scalars(
            statement.order_by(CampaignTarget.created_at.desc())
        )
    )
    summaries = [s for t in targets if (s := _individual_summary(db, t)) is not None]
    summaries.sort(key=lambda s: s.get("started_at") or "", reverse=True)
    return summaries



@router.get("/individual/{target_id}")
def get_individual_assessment(
    target_id: UUID, db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """Return one individual assessment with per-scanner detail and findings.

    Archived assessments stay retrievable: their findings, scan history and
    reports must remain accessible after archiving.
    """

    target = _load_individual_target(db, target_id, include_archived=True)
    summary = _individual_summary(db, target)
    if summary is None:
        raise not_found("Individual assessment")
    job_ids = [j["job_id"] for j in summary["scanners"]]
    detected_ids = finding_detections.finding_ids_for_jobs(
        db, [UUID(jid) for jid in job_ids]
    )
    findings = list(
        db.scalars(
            select(Finding)
            .where(Finding.id.in_(detected_ids))
            .order_by(Finding.severity, Finding.title)
        )
    ) if detected_ids else []
    summary["findings"] = [
        {
            "id": str(f.id),
            "title": f.title,
            "description": f.description,
            "severity": f.severity,
            "cve_id": f.cve_id,
            "cwe_id": f.cwe_id,
            "affected_asset": f.affected_asset,
            "affected_service": f.affected_service,
            "port": f.port,
            "protocol": f.protocol,
            "url": f.url,
            "evidence": f.evidence,
            "remediation": f.remediation,
            "verification_status": f.verification_status,
            "detection_source": f.detection_source,
        }
        for f in findings
    ]
    return summary


@router.post("/individual/{target_id}/cancel")
def cancel_individual_assessment(
    target_id: UUID, db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """Cancel all active jobs of one individual assessment (safe, per job)."""

    target = _load_individual_target(db, target_id)
    jobs = list(
        db.scalars(
            select(ScanJob).where(
                ScanJob.campaign_target_id == target.id,
                ScanJob.status.in_(
                    [ScanJobStatus.PENDING, ScanJobStatus.QUEUED, ScanJobStatus.RUNNING]
                ),
            )
        )
    )
    for job in jobs:
        request_cancellation(db, job.id)
    return {"assessment_id": str(target.id), "cancelled": len(jobs)}


@router.put("/individual/{target_id}")
def update_individual_assessment(
    target_id: UUID,
    payload: IndividualAssessmentUpdate,
    db: Session = Depends(get_db),
    principal: Optional[Principal] = Depends(get_current_principal),
) -> Dict[str, Any]:
    """Edit the metadata/configuration of an individual assessment.

    Rejected while a scan is active. Historical scan jobs are never rewritten:
    each job keeps the target/profile/config it was created with. Changing the
    target value is validated with the same scope/SSRF rules as a new scan and
    requires an explicit authorization acknowledgement.
    """

    target = _load_individual_target(db, target_id)
    if _target_has_active_scan(db, target.id):
        raise conflict(
            "This assessment has an active scan. Cancel or wait for it to finish before editing."
        )

    data = payload.model_dump(exclude_unset=True)
    changes: Dict[str, Any] = {}

    if payload.name is not None:
        name = payload.name.strip()
        if not name:
            raise api_error(422, "Assessment name must not be blank")
        if name != target.title:
            changes["name"] = {"from": target.title, "to": name}
            target.title = name

    if payload.target is not None:
        new_target = payload.target.strip()
        if new_target.lower() != target.target.strip().lower():
            require_scan_authorization(payload.authorization_acknowledged)
            _ttype, _normalized, ok, error = orchestration.classify_assessment_target(
                new_target
            )
            if not ok:
                raise api_error(422, error or "Invalid target")
            duplicate = db.scalar(
                select(CampaignTarget).where(
                    CampaignTarget.campaign_id == target.campaign_id,
                    CampaignTarget.id != target.id,
                    func.lower(func.trim(CampaignTarget.target))
                    == new_target.lower(),
                )
            )
            if duplicate is not None:
                raise conflict("Another individual assessment already uses this target")
            changes["target"] = {"from": target.target, "to": new_target}
            target.target = new_target

    if payload.profile is not None:
        if payload.profile != (target.saved_profile or "quick"):
            changes["profile"] = {
                "from": target.saved_profile or "quick",
                "to": payload.profile,
            }
            target.saved_profile = payload.profile

    if payload.config is not None:
        before = _individual_saved_config(target)["config"]
        if payload.config != before:
            changes["config"] = {"from": before, "to": payload.config}
            target.saved_config_json = json.dumps(payload.config)

    if changes:
        _audit(
            db,
            principal=principal,
            action="individual_assessment.edit",
            target=target,
            detail={"changes": changes},
        )
        db.commit()
        db.refresh(target)
    return _individual_summary(db, target) or {}


@router.post("/individual/{target_id}/archive")
def archive_individual_assessment(
    target_id: UUID,
    payload: Optional[IndividualAssessmentArchive] = None,
    db: Session = Depends(get_db),
    principal: Optional[Principal] = Depends(get_current_principal),
) -> Dict[str, Any]:
    """Archive (soft-delete) an individual assessment.

    Nothing is deleted: the target row, scan jobs, findings, detections and
    reports are preserved. The assessment is removed from the active listing.
    The shared synthetic container campaign is never deleted or modified.
    """

    target = _load_individual_target(db, target_id)
    if target.archived_at is not None:
        return {
            "assessment_id": str(target.id),
            "archived_at": target.archived_at.isoformat(),
            "already_archived": True,
        }
    if _target_has_active_scan(db, target.id):
        raise conflict(
            "This assessment has an active scan. Cancel or wait for it to finish before archiving."
        )
    reason = (payload.reason if payload else None) or None
    target.archived_at = datetime.now(timezone.utc)
    target.archive_reason = reason
    _audit(
        db,
        principal=principal,
        action="individual_assessment.archive",
        target=target,
        detail={"reason": reason},
    )
    db.commit()
    db.refresh(target)
    return {
        "assessment_id": str(target.id),
        "archived_at": target.archived_at.isoformat(),
        "archive_reason": target.archive_reason,
        "already_archived": False,
    }


@router.post("/individual/{target_id}/restore")
def restore_individual_assessment(
    target_id: UUID,
    db: Session = Depends(get_db),
    principal: Optional[Principal] = Depends(get_current_principal),
) -> Dict[str, Any]:
    """Restore an archived individual assessment to the active listing."""

    target = _load_individual_target(db, target_id, include_archived=True)
    if target.archived_at is None:
        return {"assessment_id": str(target.id), "restored": False}
    previous = target.archived_at.isoformat()
    target.archived_at = None
    target.archive_reason = None
    _audit(
        db,
        principal=principal,
        action="individual_assessment.restore",
        target=target,
        detail={"previous_archived_at": previous},
    )
    db.commit()
    return {"assessment_id": str(target.id), "restored": True}


@router.post("/individual/{target_id}/run")
def run_individual_assessment(
    target_id: UUID,
    payload: IndividualAssessmentRun,
    db: Session = Depends(get_db),
    principal: Optional[Principal] = Depends(get_current_principal),
) -> Dict[str, Any]:
    """Run a saved individual assessment again with its saved configuration.

    Creates *new* scan jobs; previous jobs and their evidence are untouched.
    Requires a renewed authorization acknowledgement and refuses to start while
    an equivalent run is already active (duplicate-execution prevention).
    """

    target = _load_individual_target(db, target_id)
    require_scan_authorization(payload.authorization_acknowledged)

    saved = _individual_saved_config(target)
    profile = payload.profile or saved["profile"]
    config = payload.config if payload.config is not None else saved["config"]

    # Duplicate execution: an active job with the same scanner set and the same
    # run configuration means this assessment is already running.
    active_jobs = list(
        db.scalars(
            select(ScanJob).where(
                ScanJob.campaign_target_id == target.id,
                ScanJob.status.in_(list(_INDIVIDUAL_ACTIVE)),
            )
        )
    )
    if active_jobs:
        fingerprint = _config_fingerprint(profile, config)
        for job in active_jobs:
            try:
                job_config = json.loads(job.config_json) if job.config_json else {}
            except (TypeError, ValueError):
                job_config = {}
            if _config_fingerprint(job.profile, job_config) == fingerprint:
                raise conflict(
                    "An equivalent run of this assessment is already active. "
                    "Wait for it to finish or cancel it first."
                )
        raise conflict(
            "This assessment already has an active scan. Wait for it to finish or cancel it first."
        )

    plan = orchestration.build_target_plan(target)
    if not plan.scanners:
        raise api_error(
            422,
            "No scanner is applicable to this target: "
            + "; ".join(s.reason for s in plan.skipped),
        )

    jobs, errors = create_jobs_for_plan(
        db,
        campaign_target_id=str(target.id),
        scanners=plan.scanners,
        profile=profile,
        config=config,
        authorization_acknowledged=payload.authorization_acknowledged,
        active_scan_confirmed=payload.active_scan_confirmed,
        actor="api",
        dispatch=True,
    )
    if not jobs:
        db.rollback()
        raise api_error(
            422,
            "Assessment could not start: "
            + ("; ".join(errors) if errors else "no scanner job was created"),
        )

    # Persist the configuration actually used, so the next re-run reuses it.
    target.saved_profile = profile
    target.saved_config_json = json.dumps(config)
    _audit(
        db,
        principal=principal,
        action="individual_assessment.rerun",
        target=target,
        detail={
            "profile": profile,
            "scanners": plan.scanners,
            "job_ids": [str(j.id) for j in jobs],
        },
    )
    db.commit()
    return {
        "assessment_id": str(target.id),
        "target": target.target,
        "target_type": plan.target_type,
        "profile": profile,
        "scanners_selected": plan.scanners,
        "scanners_skipped": [
            {"scanner_type": s.scanner_type, "reason": s.reason} for s in plan.skipped
        ],
        "job_ids": [str(j.id) for j in jobs],
        "errors": errors,
    }



@router.post("/reconcile")
def reconcile_jobs(db: Session = Depends(get_db)) -> Dict[str, Any]:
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
def get_scan_job(job_id: UUID, db: Session = Depends(get_db)) -> ScanJobDetailResponse:
    """Return a scan job with its events."""

    job = db.get(ScanJob, job_id)
    if job is None:
        raise not_found("Scan job")
    payload = _serialize_job(job, db)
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
    job_id: UUID, db: Session = Depends(get_db)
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
    job_id: UUID, db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """Request cancellation of a job."""

    job = request_cancellation(db, job_id)
    return {"status": job.status, "scan_job_id": str(job.id)}
@router.delete("/{job_id}", status_code=status.HTTP_200_OK)
def delete_scan_job(job_id: UUID, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Remove a non-running job from the queue and its history.

    Only ``pending``/``queued``/``failed`` jobs may be deleted. Running jobs must
    go through the graceful cancellation lifecycle (so the scanner subprocess is
    torn down and partial results preserved) and terminal jobs are kept as an
    audit record. Attempting any other deletion is a 409, not a silent failure.
    """

    job = db.get(ScanJob, job_id)
    if job is None:
        raise not_found("Scan job")

    if job.status == ScanJobStatus.RUNNING:
        raise conflict("A running scan cannot be deleted; cancel it instead.")
    if job.status in {ScanJobStatus.COMPLETED, ScanJobStatus.CANCELLED}:
        raise conflict(
            f"A {job.status} scan is kept as an assessment record and cannot be deleted."
        )

    # Best-effort revocation of the Celery task so a queued job is not picked up
    # after the row is gone. Failure here must not leave an orphan row behind.
    if job.celery_task_id:
        try:
            from app.workers.celery_app import app as celery_app

            celery_app.control.revoke(job.celery_task_id, terminate=False)
        except Exception:  # noqa: BLE001 - revocation is best effort
            logger.debug("Could not revoke task %s", job.celery_task_id)

    db.delete(job)
    db.commit()
    return {"status": "deleted", "scan_job_id": str(job_id)}


@router.post("/{job_id}/retry")
def retry_scan_job(
    job_id: UUID, db: Session = Depends(get_db)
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


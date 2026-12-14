"""Assessment campaign endpoints."""

from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.errors import api_error, conflict, not_found
from app.db.session import get_db
from app.models.campaign import CampaignTarget, AssessmentCampaign
from app.models.asset import Asset
from app.models.scan import ScanJob
from app.schemas.asset import ASSET_TYPES
from app.schemas.campaign import (
    CampaignCreate,
    CampaignDetailResponse,
    CampaignResponse,
    CampaignStatusUpdate,
    CampaignTargetIn,
    CampaignUpdate,
)
from app.schemas.common import PaginatedResponse
from app.services.validators import canonical_target_key, validate_target_info

router = APIRouter(prefix="/campaigns", tags=["campaigns"])

_ACTIVE_STATUSES = {"queued", "running"}
_TERMINAL_UPPER_BOUND = {"completed", "failed", "cancelled"}

# Safe lifecycle transitions: current -> allowed next status values.
_STATUS_TRANSITIONS: dict[str, set[str]] = {
    "draft": {"draft", "queued", "running", "cancelled"},
    "queued": {"queued", "running", "cancelled", "failed"},
    "running": {"running", "cancelled", "failed", "completed"},
    "completed": {"completed"},
    "failed": {"failed", "cancelled"},
    "cancelled": {"cancelled"},
}


def _target_count_subquery():
    return (
        select(func.count(CampaignTarget.id))
        .where(CampaignTarget.campaign_id == AssessmentCampaign.id)
        .correlate(AssessmentCampaign)
        .scalar_subquery()
    )


def _exclude_synthetic_campaigns(statement):
    """Hide ad-hoc/individual container campaigns from user-facing listings.

    These containers exist only to scope individual assessments; they are not
    user-created campaigns and must never appear in the campaign list or its
    counts. Genuine campaigns are unaffected.
    """

    from app.services.scan_orchestration import ADHOC_CAMPAIGN_NAMES

    return statement.where(AssessmentCampaign.name.notin_(list(ADHOC_CAMPAIGN_NAMES)))


def _check_status_transition(current: str, target: str) -> None:
    allowed = _STATUS_TRANSITIONS.get(current, {current})
    if target not in allowed:
        raise api_error(
            409,
            f"invalid status transition: '{current}' -> '{target}'",
        )


def _apply_status_side_effects(campaign: AssessmentCampaign, target: str) -> None:
    if target == "running" and campaign.started_at is None:
        campaign.started_at = func.now()
    if target == "completed" and campaign.completed_at is None:
        campaign.completed_at = func.now()
    if target == "cancelled" and campaign.cancelled_at is None:
        campaign.cancelled_at = func.now()


def _serialize_campaign(campaign: AssessmentCampaign) -> CampaignResponse:
    """Serialize a campaign with an accurate target count."""

    return CampaignResponse(
        id=campaign.id,
        name=campaign.name,
        description=campaign.description,
        assessment_type=campaign.assessment_type,
        status=campaign.status,
        target_count=len(campaign.targets),
        owner_id=campaign.owner_id,
        started_at=campaign.started_at,
        completed_at=campaign.completed_at,
        cancelled_at=campaign.cancelled_at,
        created_at=campaign.created_at,
        updated_at=campaign.updated_at,
    )


def _create_inline_targets(
    db: Session, campaign: AssessmentCampaign, entries: list[CampaignTargetIn]
) -> list[CampaignTarget]:
    """Persist campaign targets supplied inline at creation time.

    Value-based targets are integrated with the Asset registry: each is matched
    against existing Assets (by name or canonical target identity) and only
    unmatched targets create a new Asset, associated with its CampaignTarget.
    Runs entirely inside the caller's transaction.
    """

    from app.services.asset_registry import resolve_assets_for_targets

    targets: list[CampaignTarget] = []
    seen: set[str] = set()

    # Value-based entries participate in Asset auto-registration. Validate every
    # entry FIRST so a malformed target cannot leave partially-created Assets
    # behind: resolution/creation only starts once all targets are known-good.
    value_entries = [e for e in entries if e.asset_id is None]
    for entry in value_entries:
        ok, message = validate_target_info(entry.target, campaign.assessment_type)
        if not ok:
            raise api_error(422, message)

    asset_map: dict[tuple[str, str], Asset] = {}
    if value_entries:
        # Serialize concurrent campaign creations so two simultaneous
        # submissions of the same target cannot each create a new Asset. The
        # advisory lock is transaction-scoped and released at commit/rollback.
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext('asset_registry'))"))
        asset_map = resolve_assets_for_targets(
            db, ((e.title, e.target) for e in value_entries)
        )

    for entry in entries:
        if entry.asset_id is not None:
            asset = db.get(Asset, entry.asset_id)
            if asset is None:
                raise api_error(404, f"Asset {entry.asset_id} not found")
            key = canonical_target_key(asset.identifier)
            if key in seen:
                raise api_error(
                    409,
                    f"Asset {asset.identifier} is already in the payload",
                )
            seen.add(key)
            asset_id = asset.id
            target_value = asset.identifier
        else:
            key = canonical_target_key(entry.target)
            if key in seen:
                raise api_error(422, f"Duplicate target: {entry.target}")
            seen.add(key)
            asset_id = asset_map[(entry.title, entry.target)].id
            target_value = entry.target

        targets.append(
            CampaignTarget(
                campaign_id=campaign.id,
                asset_id=asset_id,
                title=entry.title,
                target=target_value,
                status=entry.status,
                scanner_profiles=entry.scanner_profiles,
                position=len(targets),
            )
        )
    db.add_all(targets)
    return targets


def _rollback_quietly(db: Session) -> None:
    """Discard the failed transaction without leaking driver details."""

    try:
        db.rollback()
    except Exception:  # noqa: BLE001 - rollback is best effort
        pass


@router.post("", response_model=CampaignResponse, status_code=status.HTTP_201_CREATED)
def create_campaign(payload: CampaignCreate, db: Session = Depends(get_db)) -> CampaignResponse:
    """Create a campaign, optionally with inline targets."""

    try:
        campaign = AssessmentCampaign(
            name=payload.name.strip(),
            description=payload.description,
            assessment_type=payload.assessment_type,
        )
        db.add(campaign)
        db.flush()
        if payload.targets:
            _create_inline_targets(db, campaign, payload.targets)
        db.commit()
    except IntegrityError as exc:
        # The unique index on (campaign_id, lower(trim(target))) is the last line
        # of defence against a duplicate; never surface driver/SQL details for it.
        _rollback_quietly(db)
        raise conflict("A duplicate target is already associated with this campaign") from exc
    db.refresh(campaign)
    return _serialize_campaign(campaign)


@router.get("", response_model=PaginatedResponse[CampaignResponse])
def list_campaigns(
    db: Session = Depends(get_db),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=200),
    status_filter: Optional[str] = Query(None, alias="status", max_length=32),
    assessment_type: Optional[str] = Query(None, max_length=64),
    search: Optional[str] = Query(None, max_length=255),
) -> tuple[list[CampaignResponse], dict]:
    """List campaigns with pagination, status/type filters and search."""

    if status_filter and status_filter not in {
        "draft",
        "queued",
        "running",
        "completed",
        "failed",
        "cancelled",
    }:
        raise api_error(422, "invalid status filter")
    if assessment_type and assessment_type not in {
        "host_network",
        "web_application",
        "combined",
    }:
        raise api_error(422, "invalid assessment_type filter")

    statement = _exclude_synthetic_campaigns(
        select(AssessmentCampaign, _target_count_subquery())
    )
    count_statement = _exclude_synthetic_campaigns(
        select(func.count(AssessmentCampaign.id))
    )
    if status_filter:
        statement = statement.where(AssessmentCampaign.status == status_filter)
        count_statement = count_statement.where(AssessmentCampaign.status == status_filter)
    if assessment_type:
        statement = statement.where(AssessmentCampaign.assessment_type == assessment_type)
        count_statement = count_statement.where(AssessmentCampaign.assessment_type == assessment_type)
    if search:
        clause = or_(
            AssessmentCampaign.name.ilike(f"%{search}%"),
            AssessmentCampaign.description.ilike(f"%{search}%"),
        )
        statement = statement.where(clause)
        count_statement = count_statement.where(clause)

    total = db.scalar(count_statement) or 0
    rows = db.execute(
        statement.order_by(AssessmentCampaign.created_at.desc(), AssessmentCampaign.name)
        .offset((page - 1) * per_page)
        .limit(per_page)
    ).all()
    items = [
        CampaignResponse(
            id=row[0].id,
            name=row[0].name,
            description=row[0].description,
            assessment_type=row[0].assessment_type,
            status=row[0].status,
            target_count=row[1],
            owner_id=row[0].owner_id,
            started_at=row[0].started_at,
            completed_at=row[0].completed_at,
            cancelled_at=row[0].cancelled_at,
            created_at=row[0].created_at,
            updated_at=row[0].updated_at,
        )
        for campaign, row in ((row[0], row) for row in rows)
    ]
    meta = {
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": (total + per_page - 1) // per_page if total else 0,
    }
    return {"items": items, "meta": meta}


@router.get("/{campaign_id}", response_model=CampaignDetailResponse)
def get_campaign(campaign_id: UUID, db: Session = Depends(get_db)) -> CampaignDetailResponse:
    """Return a campaign together with its targets."""

    campaign = db.get(AssessmentCampaign, campaign_id)
    if campaign is None:
        raise not_found("Campaign")
    targets = sorted(campaign.targets, key=lambda item: (item.position, item.created_at))
    return CampaignDetailResponse(
        id=campaign.id,
        name=campaign.name,
        description=campaign.description,
        assessment_type=campaign.assessment_type,
        status=campaign.status,
        target_count=len(targets),
        owner_id=campaign.owner_id,
        started_at=campaign.started_at,
        completed_at=campaign.completed_at,
        cancelled_at=campaign.cancelled_at,
        created_at=campaign.created_at,
        updated_at=campaign.updated_at,
        targets=targets,
    )


@router.put("/{campaign_id}", response_model=CampaignResponse)
def update_campaign(
    campaign_id: UUID, payload: CampaignUpdate, db: Session = Depends(get_db)
) -> CampaignResponse:
    """Partially update a campaign's mutable fields."""

    campaign = db.get(AssessmentCampaign, campaign_id)
    if campaign is None:
        raise not_found("Campaign")
    data = payload.model_dump(exclude_unset=True)
    for field, value in data.items():
        setattr(campaign, field, value)
    db.commit()
    db.refresh(campaign)
    return _serialize_campaign(campaign)


@router.put("/{campaign_id}/status", response_model=CampaignResponse)
def update_campaign_status(
    campaign_id: UUID, payload: CampaignStatusUpdate, db: Session = Depends(get_db)
) -> CampaignResponse:
    """Advance a campaign through its lifecycle."""

    campaign = db.get(AssessmentCampaign, campaign_id)
    if campaign is None:
        raise not_found("Campaign")
    _check_status_transition(campaign.status, payload.status)
    campaign.status = payload.status
    _apply_status_side_effects(campaign, payload.status)
    db.commit()
    db.refresh(campaign)
    return _serialize_campaign(campaign)


@router.delete("/{campaign_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_campaign(campaign_id: UUID, db: Session = Depends(get_db)) -> None:
    """Delete a campaign that is not actively executing.

    Campaigns in 'running' or 'completed' state are protected to preserve
    assessment history. Cancelled, failed and draft campaigns may be removed,
    together with their dependent scan jobs. Findings are preserved: the
    database detaches them (SET NULL on scan_job_id / campaign_target_id) so
    historical evidence is never lost. Scan jobs are deleted *before* their
    campaign targets so the ``scan_jobs.campaign_target_id`` NOT NULL constraint
    is never violated (this was the root cause of campaign-delete failures).
    """

    campaign = db.get(AssessmentCampaign, campaign_id)
    if campaign is None:
        raise not_found("Campaign")
    if campaign.status in {"running", "completed"}:
        raise api_error(
            409,
            f"Campaign in '{campaign.status}' state cannot be deleted",
        )

    target_ids = [t.id for t in campaign.targets]
    try:
        active_jobs = 0
        if target_ids:
            active_jobs = int(
                db.scalar(
                    select(func.count(ScanJob.id)).where(
                        ScanJob.campaign_target_id.in_(target_ids),
                        ScanJob.status.in_(["pending", "queued", "running"]),
                    )
                )
                or 0
            )
        if active_jobs:
            raise api_error(
                409,
                "This campaign still has pending or running scans. Cancel them before deleting the campaign.",
            )
        if target_ids:
            # Delete child scan jobs first (their findings are detached, not
            # deleted, by the DB foreign keys), then the campaign (targets cascade).
            db.execute(
                delete(ScanJob).where(ScanJob.campaign_target_id.in_(target_ids))
            )
            db.flush()
        db.delete(campaign)
        db.commit()
    except IntegrityError as exc:  # pragma: no cover - defensive
        db.rollback()
        raise conflict(
            "This campaign cannot be deleted because related records still reference it."
        ) from exc
    return None

"""Campaign-to-asset association endpoints."""

from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.campaigns import _STATUS_TRANSITIONS  # noqa: F401  (shared lifecycle map)
from app.api.errors import api_error, conflict, not_found
from app.db.session import get_db
from app.models.asset import Asset
from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.models.scan import ScanJob
from app.schemas.target import (
    CampaignTargetAdd,
    CampaignTargetRemove,
    CampaignTargetResponse,
)
from app.schemas.common import PaginatedResponse

router = APIRouter(tags=["campaign-targets"])


def _load_campaign(db: Session, campaign_id: UUID) -> AssessmentCampaign:
    campaign = db.get(AssessmentCampaign, campaign_id)
    if campaign is None:
        raise not_found("Campaign")
    return campaign


def _load_targets(db: Session, target_ids: list[UUID]) -> list[CampaignTarget]:
    targets = list(
        db.scalars(select(CampaignTarget).where(CampaignTarget.id.in_(target_ids)))
    )
    found = {target.id for target in targets}
    for target_id in target_ids:
        if target_id not in found:
            raise not_found("Campaign target")
    return targets


@router.get(
    "/campaigns/{campaign_id}/targets",
    response_model=PaginatedResponse[CampaignTargetResponse],
)
def list_campaign_targets(
    campaign_id: UUID,
    db: Session = Depends(get_db),
    page: int = 1,
    per_page: int = 50,
) -> tuple[list[CampaignTargetResponse], dict]:
    """List every target currently associated with a campaign."""

    _load_campaign(db, campaign_id)
    total = (
        db.scalar(
            select(func.count(CampaignTarget.id)).where(
                CampaignTarget.campaign_id == campaign_id
            )
        )
        or 0
    )
    targets = list(
        db.scalars(
            select(CampaignTarget)
            .where(CampaignTarget.campaign_id == campaign_id)
            .order_by(CampaignTarget.position, CampaignTarget.created_at)
            .offset((page - 1) * per_page)
            .limit(per_page)
        )
    )
    meta = {
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": (total + per_page - 1) // per_page if total else 0,
    }
    return {"items": [CampaignTargetResponse.model_validate(t, from_attributes=True) for t in targets], "meta": meta}


@router.post(
    "/campaigns/{campaign_id}/targets",
    response_model=CampaignTargetResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_campaign_targets(
    campaign_id: UUID,
    payload: CampaignTargetAdd,
    db: Session = Depends(get_db),
) -> CampaignTarget:
    """Add one or more existing assets to a campaign.

    Duplicate associations (either within the request or already present on the
    campaign) are rejected with a 409.
    """

    _load_campaign(db, campaign_id)

    assets = list(db.scalars(select(Asset).where(Asset.id.in_(payload.asset_ids))))
    if len(assets) != len(set(payload.asset_ids)):
        raise not_found("Asset")

    seen = {
        target.target.strip().lower()
        for target in db.scalars(
            select(CampaignTarget).where(CampaignTarget.campaign_id == campaign_id)
        )
    }

    next_position = db.scalar(
        select(func.max(CampaignTarget.position)).where(
            CampaignTarget.campaign_id == campaign_id
        )
    )
    position = (next_position or -1) + 1

    new_targets: list[CampaignTarget] = []
    for asset in assets:
        if asset.identifier.strip().lower() in seen:
            raise conflict(f"Asset '{asset.identifier}' is already in this campaign")
        new_targets.append(
            CampaignTarget(
                campaign_id=campaign_id,
                asset_id=asset.id,
                title=asset.name,
                target=asset.identifier,
                position=position,
            )
        )
        position += 1

    db.add_all(new_targets)
    try:
        db.commit()
    except IntegrityError as exc:  # unique (campaign_id, identifier) guard
        db.rollback()
        raise conflict("One or more assets are already associated with this campaign") from exc

    for target in new_targets:
        db.refresh(target)
    return new_targets[0]


@router.delete("/campaigns/{campaign_id}/targets/{target_id}", status_code=204)
def remove_campaign_target(
    campaign_id: UUID, target_id: UUID, db: Session = Depends(get_db)
) -> None:
    """Remove a single target association from a campaign."""

    _load_campaign(db, campaign_id)
    target = db.get(CampaignTarget, target_id)
    if target is None or target.campaign_id != campaign_id:
        raise not_found("Campaign target")
    db.delete(target)
    db.commit()
    return None


@router.delete("/campaigns/{campaign_id}/targets", status_code=204)
def remove_campaign_targets(
    campaign_id: UUID,
    payload: CampaignTargetRemove,
    db: Session = Depends(get_db),
) -> None:
    """Remove multiple targets from a campaign."""

    _load_campaign(db, campaign_id)
    targets = _load_targets(db, payload.target_ids)
    for target in targets:
        if target.campaign_id != campaign_id:
            raise not_found("Campaign target")
    for target in targets:
        db.delete(target)
    db.commit()
    return None


@router.get("/campaigns/{campaign_id}/targets/{target_id}")
def get_campaign_target(
    campaign_id: UUID, target_id: UUID, db: Session = Depends(get_db)
) -> CampaignTargetResponse:
    """Return a single campaign target."""

    _load_campaign(db, campaign_id)
    target = db.get(CampaignTarget, target_id)
    if target is None or target.campaign_id != campaign_id:
        raise not_found("Campaign target")
    return CampaignTargetResponse.model_validate(target, from_attributes=True)
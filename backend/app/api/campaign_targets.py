"""Campaign-to-asset association endpoints."""

import re
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, status
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.campaigns import _STATUS_TRANSITIONS  # noqa: F401  (shared lifecycle map)
from app.api.errors import api_error, conflict, not_found
from app.db.session import get_db
from app.models.asset import Asset
from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.models.scan import ScanJob  # noqa: F401 (relationship integrity)
from app.schemas.target import (
    CampaignTargetAdd,
    CampaignTargetRemove,
    CampaignTargetResponse,
    CampaignTargetBulk,
    CampaignTargetBulkByType,
    CampaignTargetBulkError,
    CampaignTargetBulkLine,
    CampaignTargetBulkValidation,
)
from app.schemas.common import PaginatedResponse
from app.services.validators import canonical_target_key, validate_target_info
from app.services.asset_registry import resolve_single_target_asset
from app.api.errors import ValidationErrorEnvelope

router = APIRouter(tags=["campaign-targets"])


# Canonical bulk line:  "HOSTNAME/ASSET_NAME":"IP/DOMAIN/WEB_URL"
_QUOTED_PAIR = re.compile(r'^\s*"([^"]*)"\s*:\s*"([^"]*)"\s*$')
_QUOTED_SINGLE = re.compile(r'^\s*"([^"]*)"\s*$')
_URL_SCHEMES = ("http://", "https://", "ftp://")
_MAX_BULK_TARGETS = 1000


def _split_name_target(raw: str) -> tuple[str, str]:
    """Parse the required ``"NAME":"TARGET"`` bulk-line format.

    The format is intentionally strict. Accepting unquoted or bare values made
    it too easy to paste malformed data and lose the intended target name.
    """

    match = _QUOTED_PAIR.match(raw.strip())
    if not match:
        raise ValueError('Use the format "NAME":"TARGET"')
    name = match.group(1).strip()
    target = match.group(2).strip()
    if not name:
        raise ValueError("Target name must not be blank")
    if not target:
        raise ValueError("Target value must not be blank")
    return name, target


def _derive_name(target: str) -> str:
    """Derive a sensible display name from a bare target value."""

    value = target.strip()
    if "://" in value:
        # Use the host (without scheme/port) for URLs.
        try:
            from urllib.parse import urlsplit

            host = urlsplit(value).hostname or value
            return host
        except (ValueError, UnicodeDecodeError):
            return value
    return value


def parse_bulk_targets(
    assessment_type: str,
    raw: str,
    existing_keys: Optional[set[str]] = None,
) -> CampaignTargetBulkValidation:
    """Parse + validate bulk input for a campaign assessment type.

    Reuses the existing ``validate_target_info`` (syntax + assessment-type
    semantics) and canonical duplicate detection. SSRF, authorization and
    target-scope checks that apply at scan time are NOT bypassed here; this only
    decides which lines are well-formed enough to add.
    """

    parsed: list[CampaignTargetBulkLine] = []
    errors: list[CampaignTargetBulkError] = []
    seen: set[str] = set(existing_keys or set())

    for idx, raw_line in enumerate(raw.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue  # ignore blank lines

        try:
            name, target = _split_name_target(line)
        except ValueError as exc:
            errors.append(
                CampaignTargetBulkError(line=idx, input=raw_line, message=str(exc))
            )
            continue

        ok, message = validate_target_info(target, assessment_type)
        if not ok:
            errors.append(
                CampaignTargetBulkError(line=idx, input=raw_line, message=message or "Invalid target")
            )
            continue

        key = canonical_target_key(target)
        if key in seen:
            errors.append(
                CampaignTargetBulkError(
                    line=idx, input=raw_line, message="Duplicate target in this campaign or input"
                )
            )
            continue
        seen.add(key)
        parsed.append(
            CampaignTargetBulkLine(line=idx, name=name or _derive_name(target), target=target)
        )

        if len(parsed) > _MAX_BULK_TARGETS:
            errors.append(
                CampaignTargetBulkError(
                    line=idx, input=raw_line, message=f"Too many targets (max {_MAX_BULK_TARGETS})"
                )
            )
            break

    return CampaignTargetBulkValidation(valid=len(errors) == 0, parsed=parsed, errors=errors)


def _parse_bulk_input(campaign: AssessmentCampaign, raw: str) -> CampaignTargetBulkValidation:
    """Parse + validate bulk input for an existing campaign (incl. dup detection)."""

    existing = {t.target.strip().lower() for t in campaign.targets}
    return parse_bulk_targets(campaign.assessment_type, raw, existing_keys=existing)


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
    """Add one or more targets to a campaign.

    Targets may be supplied as existing asset ids (``asset_ids``) or as raw
    target values (``targets``). Value-based targets are validated against the
    campaign's assessment type, preserving the existing target validation, SSRF
    protection and authorization controls. Duplicate associations (within the
    request or already present on the campaign) are rejected with a 409.
    """

    campaign = _load_campaign(db, campaign_id)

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

    if payload.targets is not None:
        # Validate each target value against the campaign assessment type.
        for value in payload.targets:
            ok, message = validate_target_info(value, campaign.assessment_type)
            if not ok:
                raise api_error(422, message or f"Invalid target: {value}")
            key = value.strip().lower()
            if key in seen:
                raise conflict(f"Target '{value}' is already in this campaign")
            seen.add(key)
            # Integrate with the Asset registry: reuse an existing Asset or
            # create a new one, keeping Assets and campaign targets consistent.
            asset = resolve_single_target_asset(db, name=value, target=value)
            new_targets.append(
                CampaignTarget(
                    campaign_id=campaign_id,
                    asset_id=asset.id,
                    title=value,
                    target=value,
                    position=position,
                )
            )
            position += 1
    else:
        assets = list(db.scalars(select(Asset).where(Asset.id.in_(payload.asset_ids))))
        if len(assets) != len(set(payload.asset_ids)):
            raise not_found("Asset")
        for asset in assets:
            if asset.identifier.strip().lower() in seen:
                raise conflict(f"Asset '{asset.identifier}' is already in this campaign")
            seen.add(asset.identifier.strip().lower())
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
        raise conflict("One or more targets are already associated with this campaign") from exc

    for target in new_targets:
        db.refresh(target)
    return new_targets[0]


@router.post(
    "/campaigns/targets/validate",
    response_model=CampaignTargetBulkValidation,
)
def validate_bulk_targets_by_type(
    payload: CampaignTargetBulkByType,
) -> CampaignTargetBulkValidation:
    """Parse + validate bulk input against an assessment type.

    Used by the campaign creation form where the campaign does not yet exist, so
    the user can review the parsed targets and see per-line errors before the
    campaign is created. No scope/SSRF/authorization rules are bypassed: those are
    enforced again at scan start.
    """

    return parse_bulk_targets(payload.assessment_type, payload.input)


@router.post(
    "/campaigns/{campaign_id}/targets/bulk/validate",
    response_model=CampaignTargetBulkValidation,
)
def validate_bulk_targets(
    campaign_id: UUID,
    payload: CampaignTargetBulk,
    db: Session = Depends(get_db),
) -> CampaignTargetBulkValidation:
    """Parse and validate multiline bulk target input WITHOUT persisting it.

    Returns the parsed targets plus any per-line validation errors so the UI can
    show exactly which entries are invalid and let the user correct them without
    losing the rest of the input. Existing target-scope/SSRF/authorization checks
    at scan time are unchanged.
    """

    campaign = _load_campaign(db, campaign_id)
    return _parse_bulk_input(campaign, payload.input)


@router.post("/campaigns/{campaign_id}/targets/bulk", status_code=status.HTTP_201_CREATED)
def add_bulk_targets(
    campaign_id: UUID,
    payload: CampaignTargetBulk,
    db: Session = Depends(get_db),
) -> dict:
    """Add many parsed targets at once; reject with per-line errors if invalid."""

    campaign = _load_campaign(db, campaign_id)
    result = _parse_bulk_input(campaign, payload.input)
    if not result.valid:
        raise ValidationErrorEnvelope(
            [err.model_dump() for err in result.errors]
        )

    next_position = db.scalar(
        select(func.max(CampaignTarget.position)).where(
            CampaignTarget.campaign_id == campaign_id
        )
    )
    position = (next_position or -1) + 1

    new_targets: list[CampaignTarget] = []
    for parsed in result.parsed:
        # Integrate with the Asset registry (preserving the supplied name).
        asset = resolve_single_target_asset(
            db, name=parsed.name, target=parsed.target
        )
        new_targets.append(
            CampaignTarget(
                campaign_id=campaign_id,
                asset_id=asset.id,
                title=parsed.name,
                target=parsed.target,
                position=position,
            )
        )
        position += 1

    db.add_all(new_targets)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise conflict("One or more targets are already associated with this campaign") from exc

    for target in new_targets:
        db.refresh(target)
    return {
        "created": len(new_targets),
        "items": [CampaignTargetResponse.model_validate(t, from_attributes=True) for t in new_targets],
    }


def _delete_target_safely(db: Session, target: "CampaignTarget") -> None:
    """Delete a campaign target and its jobs safely (reject while running).

    Scan jobs are removed first so the ``scan_jobs.campaign_target_id`` NOT NULL
    constraint is never violated; findings are detached by the database (SET NULL)
    and preserved. A target with a running scan cannot be safely removed and is
    rejected with a clear message.
    """

    running = db.scalar(
        select(func.count(ScanJob.id)).where(
            ScanJob.campaign_target_id == target.id,
            ScanJob.status == "running",
        )
    )
    if int(running or 0) > 0:
        raise conflict(
            "This target has a running scan and cannot be removed. Cancel the scan first."
        )
    db.execute(delete(ScanJob).where(ScanJob.campaign_target_id == target.id))
    db.flush()
    db.delete(target)


@router.delete("/campaigns/{campaign_id}/targets/{target_id}", status_code=204)
def remove_campaign_target(
    campaign_id: UUID, target_id: UUID, db: Session = Depends(get_db)
) -> None:
    """Remove a single target association from a campaign."""

    _load_campaign(db, campaign_id)
    target = db.get(CampaignTarget, target_id)
    if target is None or target.campaign_id != campaign_id:
        raise not_found("Campaign target")
    _delete_target_safely(db, target)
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
        _delete_target_safely(db, target)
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
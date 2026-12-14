"""Asset CRUD endpoints."""

from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.errors import api_error, conflict, not_found
from app.db.session import get_db
from app.models.asset import Asset
from app.schemas.asset import (
    AssetCreate,
    AssetResponse,
    AssetUpdate,
    validate_asset_identifier,
)
from app.schemas.common import PaginatedResponse

router = APIRouter(prefix="/assets", tags=["assets"])


@router.post("", response_model=AssetResponse, status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: AssetCreate, db: Session = Depends(get_db)
) -> Asset:
    """Create a new asset target."""

    ok, message = validate_asset_identifier(payload.identifier, payload.asset_type)
    if not ok:
        raise api_error(422, message)

    asset = Asset(
        name=payload.name,
        asset_type=payload.asset_type,
        identifier=payload.identifier,
        description=payload.description,
        tags=payload.tags,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


@router.get("", response_model=PaginatedResponse[AssetResponse])
def list_assets(
    db: Session = Depends(get_db),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=200),
    asset_type: Optional[str] = Query(None, max_length=64),
    search: Optional[str] = Query(None, max_length=255, description="Case-insensitive match on name and identifier"),
) -> tuple[list[Asset], dict]:
    """List assets with pagination, type filtering and search."""

    if asset_type and asset_type not in (
        "host",
        "network",
        "web_application",
        "domain",
        "ip_range",
    ):
        raise api_error(422, "invalid asset_type filter")

    statement = select(Asset)
    count_statement = select(func.count(Asset.id))
    if asset_type:
        statement = statement.where(Asset.asset_type == asset_type)
        count_statement = count_statement.where(Asset.asset_type == asset_type)
    if search:
        pattern = f"%{search}%"
        search_clause = or_(Asset.name.ilike(pattern), Asset.identifier.ilike(pattern))
        statement = statement.where(search_clause)
        count_statement = count_statement.where(search_clause)
    total = db.scalar(count_statement) or 0
    items = list(
        db.scalars(
            statement.order_by(Asset.name, Asset.id).offset((page - 1) * per_page).limit(per_page)
        )
    )
    meta = {
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": (total + per_page - 1) // per_page if total else 0,
    }
    return {"items": items, "meta": meta}


@router.get("/{asset_id}", response_model=AssetResponse)
def get_asset(asset_id: UUID, db: Session = Depends(get_db)) -> Asset:
    """Return a single asset by id."""

    asset = db.get(Asset, asset_id)
    if asset is None:
        raise not_found("Asset")
    return asset


@router.put("/{asset_id}", response_model=AssetResponse)
def update_asset(
    asset_id: UUID, payload: AssetUpdate, db: Session = Depends(get_db)
) -> Asset:
    """Partially update an asset."""

    asset = db.get(Asset, asset_id)
    if asset is None:
        raise not_found("Asset")
    data = payload.model_dump(exclude_unset=True)
    # Re-validate whenever the identifier or the type changes: switching a host
    # asset to 'domain' must be rejected if its identifier is an IP.
    if "identifier" in data or "asset_type" in data:
        ok, message = validate_asset_identifier(
            data.get("identifier", asset.identifier),
            data.get("asset_type", asset.asset_type),
        )
        if not ok:
            raise api_error(422, message)
    for field, value in data.items():
        setattr(asset, field, value)
    db.commit()
    db.refresh(asset)
    return asset


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(asset_id: UUID, db: Session = Depends(get_db)) -> None:
    """Delete an asset. Campaign target history is preserved via SET NULL."""

    asset = db.get(Asset, asset_id)
    if asset is None:
        raise not_found("Asset")
    try:
        db.delete(asset)
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise conflict(
            "This asset cannot be deleted because related records still reference it."
        ) from exc
    return None
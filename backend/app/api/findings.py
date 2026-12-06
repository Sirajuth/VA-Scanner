"""Finding retrieval and verification endpoints."""

from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.errors import api_error, not_found
from app.db.session import SessionLocal
from app.models.finding import Finding
from app.schemas.finding import FindingResponse, FindingVerifyRequest

router = APIRouter(prefix="/findings", tags=["findings"])


def _get_db() -> Session:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.get("", response_model=List[FindingResponse])
def list_findings(
    db: Session = Depends(_get_db),
    campaign_id: Optional[UUID] = Query(None),
    asset_id: Optional[UUID] = Query(None),
    severity: Optional[str] = Query(None, max_length=32),
    detection_source: Optional[str] = Query(None, max_length=64),
    cve_id: Optional[str] = Query(None, max_length=64),
    verification_status: Optional[str] = Query(None, max_length=32),
    search: Optional[str] = Query(None, max_length=255),
) -> List[FindingResponse]:
    """List findings with filters."""

    statement = select(Finding)
    if campaign_id:
        statement = statement.where(Finding.campaign_id == campaign_id)
    if asset_id:
        statement = statement.where(Finding.asset_id == asset_id)
    if severity:
        statement = statement.where(Finding.severity == severity)
    if detection_source:
        statement = statement.where(Finding.detection_source == detection_source)
    if cve_id:
        statement = statement.where(Finding.cve_id == cve_id)
    if verification_status:
        statement = statement.where(Finding.verification_status == verification_status)
    if search:
        pattern = f"%{search}%"
        statement = statement.where(
            or_(Finding.title.ilike(pattern), Finding.description.ilike(pattern))
        )
    statement = statement.order_by(Finding.created_at.desc())
    rows = list(db.scalars(statement))
    return [FindingResponse.model_validate(r, from_attributes=True) for r in rows]


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding(finding_id: UUID, db: Session = Depends(_get_db)) -> FindingResponse:
    """Return a single finding."""

    finding = db.get(Finding, finding_id)
    if finding is None:
        raise not_found("Finding")
    return FindingResponse.model_validate(finding, from_attributes=True)


@router.put("/{finding_id}/verify", response_model=FindingResponse)
def verify_finding(
    finding_id: UUID,
    payload: FindingVerifyRequest,
    db: Session = Depends(_get_db),
) -> FindingResponse:
    """Set a finding's verification status."""

    finding = db.get(Finding, finding_id)
    if finding is None:
        raise not_found("Finding")
    finding.verification_status = payload.verification_status
    db.commit()
    db.refresh(finding)
    return FindingResponse.model_validate(finding, from_attributes=True)

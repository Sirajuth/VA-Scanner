"""Finding schemas."""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class FindingResponse(BaseModel):
    id: UUID
    campaign_id: Optional[UUID] = None
    campaign_target_id: Optional[UUID] = None
    scan_job_id: Optional[UUID] = None
    asset_id: Optional[UUID] = None
    title: str
    description: Optional[str] = None
    severity: str
    cvss_score: Optional[float] = None
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    affected_asset: Optional[str] = None
    affected_service: Optional[str] = None
    port: Optional[int] = None
    protocol: Optional[str] = None
    url: Optional[str] = None
    parameter: Optional[str] = None
    detection_source: str
    scanner_finding_id: Optional[str] = None
    evidence: Optional[str] = None
    reproduction: Optional[str] = None
    remediation: Optional[str] = None
    verification_status: str
    first_detected: Optional[datetime] = None
    last_detected: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime
    model_config = ConfigDict(from_attributes=True, extra="ignore")


class FindingVerifyRequest(BaseModel):
    verification_status: str = Field(pattern="^(unverified|confirmed|false_positive|accepted_risk)$")

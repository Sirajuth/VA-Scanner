"""Pydantic schemas for the Nuclei integration (Phase 5)."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.finding import FindingResponse
from app.schemas.scan import ScanJobResponse


class NucleiProfileInfo(BaseModel):
    name: str
    label: str
    description: str
    min_timeout_seconds: int
    max_timeout_seconds: int
    allowed_overrides: List[str]
    defaults: Dict[str, Any]


class NucleiProfilesResponse(BaseModel):
    profiles: List[NucleiProfileInfo]
    defaults: Dict[str, Any]
    limits: Dict[str, Any]


class NucleiHealthResponse(BaseModel):
    ok: bool
    message: str
    version: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)
    # Discrete UI state: available | unavailable | unknown. Absent only when an
    # older payload is returned by a pre-upgrade worker.
    status: Optional[str] = "unknown"


class NucleiTemplatesStatusResponse(BaseModel):
    template_dir: str
    available: bool
    template_count: int
    pinned_nuclei_version: str
    note: str


class NucleiConfigValidationRequest(BaseModel):
    profile: str = Field(default="quick", max_length=32)
    config: Dict[str, Any] = Field(default_factory=dict)
    campaign_target_id: Optional[UUID] = None
    asset_id: Optional[UUID] = None


class NucleiConfigValidationResponse(BaseModel):
    valid: bool
    errors: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    normalized_config: Dict[str, Any] = Field(default_factory=dict)
    target: Optional[str] = None
    target_kind: Optional[str] = None
    argv_preview: List[str] = Field(default_factory=list)


class NucleiScanStartRequest(BaseModel):
    profile: str = Field(default="quick", max_length=32)
    config: Dict[str, Any] = Field(default_factory=dict)
    campaign_target_id: Optional[UUID] = None
    asset_id: Optional[UUID] = None
    authorization_acknowledged: bool = False


class NucleiScanStartResponse(BaseModel):
    scan_job_id: UUID
    status: str
    profile: str
    target: str
    campaign_target_id: UUID
    campaign_id: Optional[UUID]
    config: Dict[str, Any]
    warnings: List[str] = Field(default_factory=list)
    message: str


class NucleiArtifactResponse(BaseModel):
    id: UUID
    kind: str
    file_name: Optional[str] = None
    file_path: str
    content_type: str
    checksum: Optional[str] = None
    size_bytes: Optional[int] = None
    truncated: bool = False
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class NucleiResultsResponse(BaseModel):
    scan_job: ScanJobResponse
    execution: Dict[str, Any] = Field(default_factory=dict)
    summary: Dict[str, Any] = Field(default_factory=dict)
    findings: List[FindingResponse] = Field(default_factory=list)
    artifacts: List[NucleiArtifactResponse] = Field(default_factory=list)
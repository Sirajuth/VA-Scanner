"""Pydantic schemas for the Nmap integration (Phase 4)."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.finding import FindingResponse
from app.schemas.scan import ScanJobResponse


class NmapProfileInfo(BaseModel):
    name: str
    label: str
    description: str
    min_timeout_seconds: int
    max_timeout_seconds: int
    allowed_overrides: List[str]
    defaults: Dict[str, Any]


class NmapProfilesResponse(BaseModel):
    profiles: List[NmapProfileInfo]
    defaults: Dict[str, Any]
    limits: Dict[str, Any]


class NseScriptInfo(BaseModel):
    script_id: str
    summary: str
    category: str
    title: Optional[str] = None
    severity: Optional[str] = None
    cves: List[str] = Field(default_factory=list)
    installed: Optional[bool] = None


class NseProfileInfo(BaseModel):
    name: str
    label: str
    description: str
    scripts: List[str]


class NseCatalogResponse(BaseModel):
    profiles: List[NseProfileInfo]
    scripts: List[NseScriptInfo]
    inventory_available: bool
    approved_script_count: int


class NmapConfigValidationRequest(BaseModel):
    profile: str = Field(default="quick", max_length=32)
    config: Dict[str, Any] = Field(default_factory=dict)
    campaign_target_id: Optional[UUID] = None
    asset_id: Optional[UUID] = None


class NmapConfigValidationResponse(BaseModel):
    valid: bool
    errors: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    normalized_config: Dict[str, Any] = Field(default_factory=dict)
    target: Optional[str] = None
    target_kind: Optional[str] = None
    argv_preview: List[str] = Field(default_factory=list)


class NmapScanStartRequest(BaseModel):
    campaign_target_id: Optional[UUID] = None
    asset_id: Optional[UUID] = None
    profile: str = Field(default="quick", max_length=32)
    config: Dict[str, Any] = Field(default_factory=dict)
    authorization_acknowledged: bool = False


class NmapScanStartResponse(BaseModel):
    scan_job_id: UUID
    status: str
    scanner_type: str = "nmap"
    profile: str
    target: str
    campaign_target_id: UUID
    campaign_id: UUID
    config: Dict[str, Any]
    warnings: List[str] = Field(default_factory=list)
    message: str = "Scan queued"


class NmapHostResponse(BaseModel):
    id: UUID
    address: str
    address_type: str
    hostname: Optional[str] = None
    hostnames: List[str] = Field(default_factory=list)
    status: str
    state_reason: Optional[str] = None
    mac_address: Optional[str] = None
    vendor: Optional[str] = None
    os_name: Optional[str] = None
    os_family: Optional[str] = None
    os_accuracy: Optional[int] = None
    os_cpes: List[str] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True, extra="ignore")


class NmapPortResponse(BaseModel):
    id: UUID
    scan_host_id: UUID
    host_address: str
    port: int
    protocol: str
    state: str
    state_reason: Optional[str] = None
    service_name: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    extra_info: Optional[str] = None
    cpes: List[str] = Field(default_factory=list)
    detection_method: Optional[str] = None
    confidence: Optional[int] = None


class NmapScriptResponse(BaseModel):
    id: UUID
    script_id: str
    host_address: str
    port: Optional[int] = None
    protocol: Optional[str] = None
    output: Optional[str] = None
    elements: Dict[str, Any] = Field(default_factory=dict)
    security_state: str = "unknown"
    security_relevant: bool = False


class NmapArtifactResponse(BaseModel):
    id: UUID
    kind: str
    file_name: Optional[str] = None
    file_path: str
    content_type: str
    checksum: Optional[str] = None
    size_bytes: Optional[int] = None
    truncated: bool = False
    created_at: datetime

    model_config = ConfigDict(from_attributes=True, extra="ignore")


class NmapResultsResponse(BaseModel):
    scan_job: ScanJobResponse
    execution: Dict[str, Any] = Field(default_factory=dict)
    summary: Dict[str, Any] = Field(default_factory=dict)
    hosts: List[NmapHostResponse] = Field(default_factory=list)
    ports: List[NmapPortResponse] = Field(default_factory=list)
    scripts: List[NmapScriptResponse] = Field(default_factory=list)
    findings: List[FindingResponse] = Field(default_factory=list)
    artifacts: List[NmapArtifactResponse] = Field(default_factory=list)

"""Pydantic schemas for the OWASP ZAP integration (Phase 6)."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, HttpUrl

from app.schemas.finding import FindingResponse
from app.schemas.scan import ScanJobResponse


class ZapHealthResponse(BaseModel):
    ok: bool
    message: str
    version: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)
    # Discrete UI state: available | unavailable | unknown.
    status: Optional[str] = "unknown"


class ZapVersionResponse(BaseModel):
    pinned_version: str
    detected_version: Optional[str] = None
    ok: bool
    message: str


class ZapProfileInfo(BaseModel):
    name: str
    label: str
    description: str
    min_timeout_seconds: int
    max_timeout_seconds: int
    default_scan_mode: str
    allows_active: bool
    allowed_overrides: List[str]
    defaults: Dict[str, Any]


class ZapProfilesResponse(BaseModel):
    profiles: List[ZapProfileInfo]
    defaults: Dict[str, Any]
    limits: Dict[str, Any]


class ZapPolicyResponse(BaseModel):
    active_policy: str
    blocked_active_scanner_ids: List[str]
    policy: str
    severity_note: str


class ZapCapabilitiesResponse(BaseModel):
    enabled: bool
    version: Optional[str] = None
    pinned_version: str
    version_matches_pinned: Optional[bool] = None
    ajax_spider_available: bool = False
    openapi_available: bool = False
    api_key_configured: bool = False
    reason: Optional[str] = None


class ZapScanModeEnum:
    PASSIVE = "passive"
    ACTIVE = "active"


class ZapConfigValidationRequest(BaseModel):
    profile: str = Field(default="quick", max_length=32)
    config: Dict[str, Any] = Field(default_factory=dict)
    campaign_target_id: Optional[UUID] = None
    asset_id: Optional[UUID] = None


class ZapConfigValidationResponse(BaseModel):
    valid: bool
    errors: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    normalized_config: Dict[str, Any] = Field(default_factory=dict)
    target: Optional[str] = None
    target_kind: Optional[str] = None
    scope: Dict[str, Any] = Field(default_factory=dict)


class ZapScanStartRequest(BaseModel):
    profile: str = Field(default="quick", max_length=32)
    config: Dict[str, Any] = Field(default_factory=dict)
    campaign_target_id: Optional[UUID] = None
    asset_id: Optional[UUID] = None
    authorization_acknowledged: bool = False
    active_scan_confirmed: bool = False


class ZapScanStartResponse(BaseModel):
    scan_job_id: UUID
    status: str
    profile: str
    target: str
    campaign_target_id: UUID
    campaign_id: Optional[UUID] = None
    scan_mode: str
    active_scan: bool
    config: Dict[str, Any]
    warnings: List[str] = Field(default_factory=list)
    message: str


class ZapArtifactResponse(BaseModel):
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


class ZapResultsResponse(BaseModel):
    scan_job: ScanJobResponse
    execution: Dict[str, Any] = Field(default_factory=dict)
    summary: Dict[str, Any] = Field(default_factory=dict)
    findings: List[FindingResponse] = Field(default_factory=list)
    artifacts: List[ZapArtifactResponse] = Field(default_factory=list)


class ZapProgressResponse(BaseModel):
    scan_job_id: UUID
    status: str
    progress_state: str
    scan_mode: Optional[str] = None
    spider_urls_discovered: Optional[int] = None
    alerts: Optional[int] = None


class ZapOpenApiImportRequest(BaseModel):
    """Submit an OpenAPI document to be imported at scan time.

    The import happens inside the worker (ZAP is the importer), never in the
    API container. A document URL must be an authorized, in-scope destination;
    cloud metadata / internal infrastructure are rejected.
    """

    campaign_target_id: Optional[UUID] = None
    asset_id: Optional[UUID] = None
    openapi_url: Optional[HttpUrl] = None
    # Inline document support is intentionally limited to URLs to avoid storing
    # large documents in PostgreSQL; uploads are handled as artifact files.
    note: Optional[str] = None


class ZapOpenApiImportResponse(BaseModel):
    ok: bool
    message: str
    validated_url: Optional[str] = None
    target: Optional[str] = None
    warnings: List[str] = Field(default_factory=list)
    import_metadata: Dict[str, Any] = Field(default_factory=dict)
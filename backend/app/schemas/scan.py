"""Scan job schemas."""

from datetime import datetime
from typing import Any, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ScanJobCreate(BaseModel):
    campaign_target_id: UUID
    scanner_type: str = Field(min_length=1, max_length=64)
    profile: str = Field(default="quick", max_length=64)
    config: dict[str, Any] = Field(default_factory=dict)
    authorization_acknowledged: bool = False


class CampaignScanStart(BaseModel):
    scanner_type: str = Field(default="safe_test", min_length=1, max_length=64)
    profile: str = Field(default="quick", max_length=64)
    config: dict[str, Any] = Field(default_factory=dict)
    authorization_acknowledged: bool = False
    # Required only when the campaign-wide run requests active ZAP scanning.
    active_scan_confirmed: bool = False


class AssessmentTargetPreview(BaseModel):
    """Request to classify a raw target without starting a scan."""

    target: str = Field(min_length=1, max_length=1024)


class AssessmentStart(BaseModel):
    """Start one unified assessment across all applicable scanners.

    Targets a single target for an individual assessment. The target is provided
    in exactly one of three ways:

    * ``campaign_target_id`` -- an existing campaign target,
    * ``asset_id``           -- an existing registered asset,
    * ``target`` (+ ``name``) -- a manual target entered as ``"NAME":"TARGET"``
      style value, without first registering an asset.

    The platform selects the applicable scanners from the target type.
    """

    campaign_target_id: Optional[UUID] = None
    asset_id: Optional[UUID] = None
    # Manual target (IP / domain / URL) and optional display name. Used only when
    # neither a campaign_target_id nor an asset_id is supplied.
    target: Optional[str] = Field(default=None, max_length=1024)
    name: Optional[str] = Field(default=None, max_length=255)
    profile: str = Field(default="quick", max_length=64)
    config: dict[str, Any] = Field(default_factory=dict)
    authorization_acknowledged: bool = False
    # Required only when the resolved configuration requests active ZAP scanning.
    active_scan_confirmed: bool = False


class IndividualAssessmentUpdate(BaseModel):
    """Editable metadata/configuration of a saved individual assessment.

    Only the assessment's *current* configuration is changed. Historical scan
    jobs keep their own immutable target/profile/config snapshot.
    """

    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    target: Optional[str] = Field(default=None, min_length=1, max_length=1024)
    profile: Optional[str] = Field(default=None, min_length=1, max_length=64)
    config: Optional[dict[str, Any]] = None
    authorization_acknowledged: bool = False

    model_config = ConfigDict(extra="forbid")


class IndividualAssessmentArchive(BaseModel):
    """Archive (soft-delete) request for an individual assessment."""

    reason: Optional[str] = Field(default=None, max_length=255)


class IndividualAssessmentRun(BaseModel):
    """Re-run a saved individual assessment.

    ``authorization_acknowledged`` is mandatory: a re-run launches new scans and
    must renew the same explicit authorization as a first run.
    """

    profile: Optional[str] = Field(default=None, min_length=1, max_length=64)
    config: Optional[dict[str, Any]] = None
    authorization_acknowledged: bool = False
    active_scan_confirmed: bool = False


class ScanJobResponse(BaseModel):
    id: UUID
    campaign_target_id: UUID
    scanner_type: str
    status: str
    celery_task_id: Optional[str] = None
    queued_at: Optional[datetime] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    dispatch_state: str = "local"
    progress_state: str = "Created"
    retry_count: int = 0
    max_retries: int = 2
    cancel_requested: bool = False
    worker_name: Optional[str] = None
    error_message: Optional[str] = None
    scanner_version: Optional[str] = None
    authorization_acknowledged: bool = False
    # User-facing display metadata (computed, never stored). The UUID remains
    # the primary API/database reference; ``display_name`` is only a label.
    display_name: Optional[str] = None
    assessment_name: Optional[str] = None
    campaign_id: Optional[UUID] = None
    campaign_name: Optional[str] = None
    target: Optional[str] = None
    scanner_label: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    model_config = ConfigDict(from_attributes=True)


class ScanJobDetailResponse(ScanJobResponse):
    events: list[dict[str, Any]] = Field(default_factory=list)


class QueueStatsResponse(BaseModel):
    total: int
    pending: int
    queued: int
    running: int
    completed: int
    failed: int
    cancelled: int
    max_active: int
    active_count: int


class CampaignProgressResponse(BaseModel):
    campaign_id: UUID
    status: str
    total_targets: int
    total_jobs: int
    pending: int
    queued: int
    running: int
    completed: int
    failed: int
    cancelled: int
    progress_percent: float
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    cancelled_at: Optional[datetime] = None

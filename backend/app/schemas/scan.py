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

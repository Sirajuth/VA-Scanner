"""Campaign target request and response schemas."""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class CampaignTargetResponse(BaseModel):
    """Serialized campaign target returned by the API."""

    id: UUID
    campaign_id: UUID
    asset_id: Optional[UUID] = None
    asset_name: Optional[str] = None
    asset_identifier: Optional[str] = None
    asset_type: Optional[str] = None
    title: str
    target: str
    status: str
    scanner_profiles: Optional[str] = None
    position: int
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    cancelled_at: Optional[datetime] = None
    error_message: Optional[str] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True, extra="ignore")


class CampaignTargetAdd(BaseModel):
    """Payload for adding targets to a campaign by asset id."""

    asset_ids: list[UUID] = Field(min_length=1, max_length=1000)


class CampaignTargetRemove(BaseModel):
    """Payload for removing a target from a campaign."""

    target_ids: list[UUID] = Field(min_length=1, max_length=1000)
"""Campaign request and response schemas."""

from datetime import datetime
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.campaign import AssessmentType, CampaignStatus
from app.schemas.target import CampaignTargetResponse
from app.services.validators import canonical_target_key

MAX_TARGETS_PER_CAMPAIGN = 1000


ASSESSMENT_TYPES = (
    AssessmentType.HOST_NETWORK,
    AssessmentType.WEB_APPLICATION,
    AssessmentType.COMBINED,
)
_RESTRICTED_STATUS = {"running", "completed"}


def _validate_status_transition(
    current: str, target: str, *, context: str = "campaign"
) -> None:
    """Enforce safe lifecycle rules for a status change."""

    if target == current:
        return
    if current == "cancelled":
        raise ValueError(f"{context} is cancelled and cannot be resumed")
    if current == "completed" and target not in {"completed"}:
        raise ValueError("a completed campaign status cannot be changed")
    if current in _RESTRICTED_STATUS and target != current:
        raise ValueError(
            f"{context} with status '{current}' cannot transition to '{target}'"
        )


class CampaignTargetIn(BaseModel):
    """Target supplied inline at campaign creation."""

    title: str = Field(min_length=1, max_length=255)
    target: str = Field(min_length=1, max_length=1024)
    asset_id: Optional[UUID] = None
    status: Literal["pending", "queued", "running", "completed", "failed", "cancelled"] = "pending"
    scanner_profiles: Optional[str] = Field(default=None, max_length=1000)

    @field_validator("title", "target")
    @classmethod
    def strip_required(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value


class CampaignCreate(BaseModel):
    """Payload for creating a campaign with targets."""

    name: str = Field(min_length=1, max_length=255)
    description: Optional[str] = Field(default=None, max_length=10000)
    assessment_type: Literal["host_network", "web_application", "combined"] = (
        AssessmentType.COMBINED
    )
    targets: list[CampaignTargetIn] = Field(default_factory=list, max_length=MAX_TARGETS_PER_CAMPAIGN)

    @field_validator("name")
    @classmethod
    def strip_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value

    @field_validator("targets")
    @classmethod
    def reject_duplicate_inline_targets(cls, values: list[CampaignTargetIn]):
        """Reject inline targets that map to the same database key.

        Duplicate detection must mirror the database uniqueness constraint
        ``(campaign_id, lower(trim(target)))`` so that it is independent of
        the human-readable target title.
        """

        seen: set[str] = set()
        for item in values:
            key = canonical_target_key(item.target)
            if key in seen:
                raise ValueError(f"duplicate target: {item.target}")
            seen.add(key)
        return values


class CampaignUpdate(BaseModel):
    """Payload for partially updating a campaign."""

    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    description: Optional[str] = Field(default=None, max_length=10000)
    assessment_type: Optional[
        Literal["host_network", "web_application", "combined"]
    ] = None

    model_config = ConfigDict(extra="forbid")


class CampaignStatusUpdate(BaseModel):
    """Payload for lifecycle status changes."""

    status: Literal["draft", "queued", "running", "completed", "failed", "cancelled"]


class CampaignResponse(BaseModel):
    """Serialized campaign returned by the API."""

    id: UUID
    name: str
    description: Optional[str] = None
    assessment_type: str
    status: str
    target_count: int
    owner_id: Optional[UUID] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    cancelled_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True, extra="ignore")


class CampaignDetailResponse(CampaignResponse):
    """A campaign including all associated targets."""

    targets: list[CampaignTargetResponse] = Field(default_factory=list)
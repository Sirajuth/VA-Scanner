"""Campaign target request and response schemas."""

from datetime import datetime
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.services.validators import canonical_target_key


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
    """Payload for adding targets to a campaign.

    Targets may be supplied either as existing asset ids (``asset_ids``) or as
    raw target values (``targets``), which are validated against the campaign's
    assessment type. Exactly one of the two must be provided.
    """

    asset_ids: Optional[list[UUID]] = Field(default=None, max_length=1000)
    targets: Optional[list[str]] = Field(default=None, max_length=1000)

    @field_validator("targets")
    @classmethod
    def strip_targets(cls, values: Optional[list[str]]) -> Optional[list[str]]:
        if values is None:
            return None
        cleaned: list[str] = []
        for value in values:
            value = value.strip()
            if not value:
                raise ValueError("target value must not be blank")
            cleaned.append(value)
        return cleaned

    @model_validator(mode="after")
    def require_one_input(self) -> "CampaignTargetAdd":
        if not self.asset_ids and not self.targets:
            raise ValueError("provide either asset_ids or targets")
        if self.asset_ids and self.targets:
            raise ValueError("provide only one of asset_ids or targets")
        return self

    @field_validator("targets")
    @classmethod
    def reject_duplicate_targets(cls, values: Optional[list[str]]) -> Optional[list[str]]:
        if values is None:
            return None
        seen: set[str] = set()
        for value in values:
            key = canonical_target_key(value)
            if key in seen:
                raise ValueError(f"duplicate target: {value}")
            seen.add(key)
        return values


class CampaignTargetBulk(BaseModel):
    """Multiline bulk target input for a campaign.

    Accepts one target per line in either ``"NAME":"TARGET"`` (requested form) or
    a tolerant fallback (``NAME:TARGET`` / bare ``TARGET``). Parsing is tolerant:
    blank lines are ignored, whitespace is trimmed, and the raw text is echoed
    back (with line numbers) when any line is invalid so users can correct entries
    without retyping. Actual validation is performed by the API endpoint using the
    existing target validators.
    """

    input: str = Field(min_length=1, max_length=100_000)


class CampaignTargetBulkByType(CampaignTargetBulk):
    """Bulk target input validated against an assessment type (campaign create)."""

    assessment_type: Literal["host_network", "web_application", "combined"]


class CampaignTargetBulkLine(BaseModel):
    """One parsed line of bulk input."""

    line: int
    name: str
    target: str


class CampaignTargetBulkError(BaseModel):
    """A single offending line with a human-readable reason."""

    line: int
    input: str
    message: str


class CampaignTargetBulkValidation(BaseModel):
    """Result of validating (not persisting) bulk target input."""

    valid: bool
    parsed: list[CampaignTargetBulkLine] = Field(default_factory=list)
    errors: list[CampaignTargetBulkError] = Field(default_factory=list)


class CampaignTargetRemove(BaseModel):
    """Payload for removing a target from a campaign."""

    target_ids: list[UUID] = Field(min_length=1, max_length=1000)
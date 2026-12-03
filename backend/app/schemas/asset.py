"""Asset request and response schemas."""

from datetime import datetime
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.asset import AssetType


ASSET_TYPES = (
    AssetType.HOST,
    AssetType.NETWORK,
    AssetType.WEB_APPLICATION,
    AssetType.DOMAIN,
    AssetType.IP_RANGE,
)


class AssetBase(BaseModel):
    """Fields shared by asset create and update requests."""

    name: str = Field(min_length=1, max_length=255)
    asset_type: Literal["host", "network", "web_application", "domain", "ip_range"]
    identifier: str = Field(min_length=1, max_length=1024)
    description: Optional[str] = Field(default=None, max_length=2000)
    tags: Optional[str] = Field(default=None, max_length=1000)


class AssetCreate(AssetBase):
    """Payload for creating an asset."""

    @field_validator("name", "identifier")
    @classmethod
    def strip_required(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value


class AssetUpdate(BaseModel):
    """Payload for partially updating an asset."""

    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    asset_type: Optional[
        Literal["host", "network", "web_application", "domain", "ip_range"]
    ] = None
    identifier: Optional[str] = Field(default=None, min_length=1, max_length=1024)
    description: Optional[str] = Field(default=None, max_length=2000)
    tags: Optional[str] = Field(default=None, max_length=1000)

    model_config = ConfigDict(extra="forbid")


class AssetResponse(BaseModel):
    """Serialized asset returned by the API."""

    id: UUID
    name: str
    asset_type: str
    identifier: str
    description: Optional[str] = None
    tags: Optional[str] = None
    owner_id: Optional[UUID] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)
"""Asset request and response schemas."""

from datetime import datetime
from typing import Literal, Optional
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.asset import AssetType
from app.services.validators import validate_target_info


ASSET_TYPES = (
    AssetType.HOST,
    AssetType.NETWORK,
    AssetType.WEB_APPLICATION,
    AssetType.DOMAIN,
    AssetType.IP_RANGE,
)


def _unsafe_identifier_reason(text: str) -> Optional[str]:
    """Return why ``text`` is unsafe as a scan target, or None if it is safe.

    Reuses the scan-scope guards (``_reject_reason``) so an Asset can never be
    registered with an identifier the scanner would refuse: leading ``-``
    option injection, shell metacharacters, Nmap target-list expansion or
    control characters. URL identifiers are checked on their host component,
    exactly like ``validate_nmap_target`` does, because a URL path may
    legitimately contain ``?``, ``&`` and ``=``.
    """

    # Imported lazily: target_scope pulls in runtime settings, which the schema
    # module does not otherwise need at import time.
    from app.services.target_scope import _reject_reason

    candidate = text
    if "://" in text:
        try:
            parsed = urlsplit(text)
        except ValueError:
            return "Target URL could not be parsed"
        candidate = (parsed.hostname or "").strip()
        if not candidate:
            return "Target URL has no host component"
    return _reject_reason(candidate)


def validate_asset_identifier(identifier: str, asset_type: str) -> tuple[bool, str]:
    """Validate an asset identifier against its asset type.

    Single entry point shared by the create and update endpoints so both paths
    enforce the same rules: the supported target syntax for the asset type
    (``validate_target_info``) plus the scan-scope character guards. The
    scan-side CIDR size limit is intentionally not applied here - it is a
    per-job scope limit enforced when a scan is created, not a property of an
    asset record.
    """

    text = (identifier or "").strip()
    ok, message = validate_target_info(text, asset_type)
    if not ok:
        return False, message
    reason = _unsafe_identifier_reason(text)
    if reason:
        return False, reason
    return True, ""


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

    @field_validator("name", "identifier")
    @classmethod
    def strip_optional(cls, value: Optional[str]) -> Optional[str]:
        """Normalise whitespace so an update cannot store a padded identifier."""

        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value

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
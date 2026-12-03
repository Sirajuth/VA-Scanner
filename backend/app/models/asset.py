"""Asset model — hosts, networks, and web applications."""

import uuid
from typing import Optional

from sqlalchemy import Enum as SAEnum, ForeignKey, String
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDMixin


class AssetType:
    """Asset type enumeration values."""

    HOST = "host"
    NETWORK = "network"
    WEB_APPLICATION = "web_application"
    DOMAIN = "domain"
    IP_RANGE = "ip_range"


class Asset(UUIDMixin, TimestampMixin, Base):
    """A target asset under assessment."""

    __tablename__ = "assets"

    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    asset_type: Mapped[str] = mapped_column(
        SAEnum(
            AssetType.HOST,
            AssetType.NETWORK,
            AssetType.WEB_APPLICATION,
            AssetType.DOMAIN,
            AssetType.IP_RANGE,
            name="asset_type_enum",
            create_type=False,
        ),
        nullable=False,
    )
    identifier: Mapped[str] = mapped_column(
        String(1024), nullable=False, index=True
    )  # IP, hostname, CIDR, or URL
    description: Mapped[Optional[str]] = mapped_column(String(2000), nullable=True)
    owner_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    tags: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)
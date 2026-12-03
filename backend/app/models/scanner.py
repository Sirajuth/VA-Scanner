"""Scanner integration and profile models."""

import uuid
from typing import Optional

from sqlalchemy import Boolean, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDMixin


class ScannerIntegration(UUIDMixin, TimestampMixin, Base):
    """Registered scanner integration and its runtime configuration."""

    __tablename__ = "scanner_integrations"

    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    scanner_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)  # nmap, nuclei, zap
    version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    config_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # JSON string
    last_health_check_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    health_status: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")


class ScannerProfile(UUIDMixin, TimestampMixin, Base):
    """Reusable scan profile/template for a scanner."""

    __tablename__ = "scanner_profiles"

    name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    scanner_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    profile_type: Mapped[str] = mapped_column(String(64), nullable=False, default="full")  # quick/full/custom
    config_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

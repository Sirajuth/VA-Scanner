"""Assessment campaign and campaign target models."""

import uuid
from datetime import datetime
from typing import List, Optional

from sqlalchemy import (
    DateTime,
    Enum as SAEnum,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDMixin


class AssessmentType:
    """Assessment campaign type enumeration values."""

    HOST_NETWORK = "host_network"
    WEB_APPLICATION = "web_application"
    COMBINED = "combined"


class CampaignStatus:
    """Campaign lifecycle status enumeration values."""

    DRAFT = "draft"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class TargetStatus:
    """Campaign target lifecycle status enumeration values."""

    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AssessmentCampaign(UUIDMixin, TimestampMixin, Base):
    """A container grouping multiple targets under a single assessment."""

    __tablename__ = "assessment_campaigns"

    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    assessment_type: Mapped[str] = mapped_column(
        SAEnum(
            AssessmentType.HOST_NETWORK,
            AssessmentType.WEB_APPLICATION,
            AssessmentType.COMBINED,
            name="assessment_type_enum",
            create_type=False,
        ),
        nullable=False,
        default=AssessmentType.COMBINED,
    )
    status: Mapped[str] = mapped_column(
        SAEnum(
            CampaignStatus.DRAFT,
            CampaignStatus.QUEUED,
            CampaignStatus.RUNNING,
            CampaignStatus.COMPLETED,
            CampaignStatus.FAILED,
            CampaignStatus.CANCELLED,
            name="campaign_status_enum",
            create_type=False,
        ),
        nullable=False,
        default=CampaignStatus.DRAFT,
        index=True,
    )
    owner_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    started_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    cancelled_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    targets: Mapped[List["CampaignTarget"]] = relationship(
        "CampaignTarget",
        back_populates="campaign",
        cascade="all, delete-orphan",
        order_by="CampaignTarget.created_at",
    )


class CampaignTarget(UUIDMixin, TimestampMixin, Base):
    """A single target (asset) belonging to a campaign."""

    __tablename__ = "campaign_targets"

    campaign_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("assessment_campaigns.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    asset_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    target: Mapped[str] = mapped_column(String(1024), nullable=False)
    status: Mapped[str] = mapped_column(
        SAEnum(
            TargetStatus.PENDING,
            TargetStatus.QUEUED,
            TargetStatus.RUNNING,
            TargetStatus.COMPLETED,
            TargetStatus.FAILED,
            TargetStatus.CANCELLED,
            name="target_status_enum",
            create_type=False,
        ),
        nullable=False,
        default=TargetStatus.PENDING,
        index=True,
    )
    scanner_profiles: Mapped[Optional[str]] = mapped_column(
        String(1000), nullable=True
    )  # Comma-separated profile identifiers selected for this target
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    started_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    cancelled_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # --- Individual-assessment lifecycle (archive without deleting history) ---
    # An individual assessment is a target row inside a synthetic container
    # campaign. Archiving marks it here so the target (and everything that
    # references it: jobs, findings, detections, reports) is preserved.
    archived_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    archive_reason: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    # Last explicit run configuration, reused by "Run again".
    saved_config_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    saved_profile: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    campaign: Mapped["AssessmentCampaign"] = relationship(
        "AssessmentCampaign", back_populates="targets"
    )

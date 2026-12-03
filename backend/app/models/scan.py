"""Scan job and scan event models."""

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
    Boolean,
    func,
)
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDMixin


class ScanJobStatus:
    """Scan job lifecycle status enumeration values."""

    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

    STATUSES = (PENDING, QUEUED, RUNNING, COMPLETED, FAILED, CANCELLED)


class ScanJob(UUIDMixin, TimestampMixin, Base):
    """A scanner execution job linked to a campaign target."""

    __tablename__ = "scan_jobs"

    campaign_target_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("campaign_targets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scanner_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    profile: Mapped[str] = mapped_column(String(128), nullable=False, default="default")
    status: Mapped[str] = mapped_column(
        SAEnum(
            ScanJobStatus.PENDING,
            ScanJobStatus.QUEUED,
            ScanJobStatus.RUNNING,
            ScanJobStatus.COMPLETED,
            ScanJobStatus.FAILED,
            ScanJobStatus.CANCELLED,
            name="scan_job_status_enum",
            create_type=False,
        ),
        nullable=False,
        default=ScanJobStatus.PENDING,
        index=True,
    )
    queued_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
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
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Phase 3 orchestration fields
    celery_task_id: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True, index=True
    )
    worker_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    dispatch_state: Mapped[str] = mapped_column(
        String(32), nullable=False, default="local", server_default="local", index=True
    )  # local, pending_dispatch, dispatched, dispatch_failed
    progress_state: Mapped[str] = mapped_column(
        String(64), nullable=False, default="Created", server_default="Created"
    )
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    max_retries: Mapped[int] = mapped_column(Integer, nullable=False, default=2, server_default="2")
    parent_job_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    cancel_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=sa.text("false")
    )
    config_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Raw output storage metadata (filesystem path, checksum, size)
    raw_output_path: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    raw_output_checksum: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    raw_output_size_bytes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    # Phase 4 — Nmap execution metadata
    authorization_acknowledged: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=sa.text("false")
    )
    authorized_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    scanner_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    execution_metadata_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    campaign_target = relationship(
        "CampaignTarget",
        foreign_keys=[campaign_target_id],
        backref="scan_jobs",
    )

    events: Mapped[List["ScanEvent"]] = relationship(
        "ScanEvent",
        back_populates="scan_job",
        cascade="all, delete-orphan",
        order_by="ScanEvent.created_at",
    )


class ScanEvent(UUIDMixin, TimestampMixin, Base):
    """A persisted execution event for observability and state recovery."""

    __tablename__ = "scan_events"

    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    scan_job: Mapped["ScanJob"] = relationship("ScanJob", back_populates="events")
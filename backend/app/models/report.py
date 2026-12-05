"""Report and audit log models."""

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDMixin


class ReportStatus:
    """Report generation lifecycle status enumeration values."""

    QUEUED = "queued"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

    ALL = (QUEUED, PROCESSING, COMPLETED, FAILED, CANCELLED)


class ReportType:
    """Supported report types."""

    CAMPAIGN_ASSESSMENT = "campaign_assessment"
    TECHNICAL = "technical"
    EXECUTIVE = "executive"
    FINDINGS_EXPORT = "findings_export"

    ALL = (CAMPAIGN_ASSESSMENT, TECHNICAL, EXECUTIVE, FINDINGS_EXPORT)


class ReportFormat:
    """Supported output formats."""

    PDF = "pdf"
    DOCX = "docx"
    CSV = "csv"
    XLSX = "xlsx"

    ALL = (PDF, DOCX, CSV, XLSX)


# Report statuses that permit a cancel request.
CANCELLABLE_STATUSES = (ReportStatus.QUEUED, ReportStatus.PROCESSING)
# Report statuses eligible for retry after failure.
RETRYABLE_STATUSES = (ReportStatus.FAILED, ReportStatus.CANCELLED)


class Report(UUIDMixin, TimestampMixin, Base):
    """Generated assessment report metadata and immutable snapshot reference.

    ``name`` is the report title. ``format`` is the *primary* output format and
    stays synchronized with the first requested format; all requested formats
    are recorded in ``formats_json``. The immutable source snapshot is stored on
    disk (``snapshot_path`` / ``snapshot_checksum``) so a completed report never
    silently changes when its source findings are later modified. Snapshot and
    artifact filesystem paths are internal only and must never be returned by
    the API.
    """

    __tablename__ = "reports"

    __table_args__ = (
        # Version numbers increment per campaign + report_type. The partial
        # unique index handles the nullable campaign_id case (findings-export
        # reports may be campaign-independent).
        Index(
            "uq_reports_campaign_type_version",
            "campaign_id",
            "report_type",
            "version",
            unique=True,
            postgresql_where="campaign_id IS NOT NULL",
        ),
        Index("ix_reports_status", "status"),
        Index("ix_reports_created_at", "created_at"),
    )

    campaign_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("assessment_campaigns.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    report_type: Mapped[str] = mapped_column(String(64), nullable=False, default="executive")
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    format: Mapped[str] = mapped_column(String(16), nullable=False, default="pdf")
    formats_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # JSON array
    filters_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # JSON object
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=ReportStatus.QUEUED, server_default=ReportStatus.QUEUED
    )
    file_path: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    checksum: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    snapshot_meta_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # JSON object
    snapshot_path: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    snapshot_checksum: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    summary_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # JSON object
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    celery_task_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    cancel_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    requested_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    generated_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    artifacts: Mapped[list["ReportArtifact"]] = relationship(
        "ReportArtifact",
        back_populates="report",
        cascade="all, delete-orphan",
        order_by="ReportArtifact.created_at",
    )


class ReportArtifact(UUIDMixin, TimestampMixin, Base):
    """A generated output artifact for a report (PDF / DOCX / CSV / XLSX).

    ``file_path`` is an internal storage path used only for controlled
    download; it is never exposed through the API. Downloads are authorized by
    report id + format via dedicated endpoints.
    """

    __tablename__ = "report_artifacts"

    __table_args__ = (
        Index("ix_report_artifacts_report_id", "report_id"),
    )

    report_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("reports.id", ondelete="CASCADE"),
        nullable=False,
    )
    format: Mapped[str] = mapped_column(String(16), nullable=False)
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    file_path: Mapped[str] = mapped_column(String(2048), nullable=False)
    content_type: Mapped[str] = mapped_column(String(128), nullable=False, default="application/octet-stream")
    size_bytes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    checksum: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)

    report: Mapped["Report"] = relationship("Report", back_populates="artifacts")


class AuditLog(UUIDMixin, TimestampMixin, Base):
    """Audit log for important actions."""

    __tablename__ = "audit_logs"

    actor_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    resource_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

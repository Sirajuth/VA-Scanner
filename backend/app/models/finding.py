"""Finding and evidence models for normalized vulnerability data."""

import uuid
from datetime import datetime
from typing import List, Optional

from sqlalchemy import (
    DateTime,
    Enum as SAEnum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDMixin


class Severity:
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class VerificationStatus:
    UNVERIFIED = "unverified"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"


class Finding(UUIDMixin, TimestampMixin, Base):
    """Normalized finding from any scanner."""

    __tablename__ = "findings"

    campaign_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("assessment_campaigns.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    campaign_target_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("campaign_targets.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    scan_job_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    asset_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("assets.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(
        SAEnum(
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFORMATIONAL,
            name="finding_severity_enum",
            create_type=False,
        ),
        nullable=False,
        default=Severity.INFORMATIONAL,
        index=True,
    )
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cve_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    cwe_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)

    affected_asset: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    affected_service: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    url: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    parameter: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    detection_source: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    scanner_finding_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    evidence: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    reproduction: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    remediation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    verification_status: Mapped[str] = mapped_column(
        SAEnum(
            VerificationStatus.UNVERIFIED,
            VerificationStatus.CONFIRMED,
            VerificationStatus.FALSE_POSITIVE,
            VerificationStatus.ACCEPTED_RISK,
            name="verification_status_enum",
            create_type=False,
        ),
        nullable=False,
        default=VerificationStatus.UNVERIFIED,
        index=True,
    )
    first_detected: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_detected: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    evidences: Mapped[List["FindingEvidence"]] = relationship(
        "FindingEvidence", back_populates="finding", cascade="all, delete-orphan"
    )
    references: Mapped[List["VulnerabilityReference"]] = relationship(
        "VulnerabilityReference", back_populates="finding", cascade="all, delete-orphan"
    )


class FindingEvidence(UUIDMixin, TimestampMixin, Base):
    """Structured evidence attached to a finding."""

    __tablename__ = "finding_evidences"

    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False, default="text")
    content: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    file_path: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    checksum: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    file_size_bytes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    finding: Mapped["Finding"] = relationship("Finding", back_populates="evidences")


class VulnerabilityReference(UUIDMixin, TimestampMixin, Base):
    """External reference/advisory for a finding."""

    __tablename__ = "vulnerability_references"

    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    url: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    reference_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    finding: Mapped["Finding"] = relationship("Finding", back_populates="references")


class FindingDetection(UUIDMixin, TimestampMixin, Base):
    """Association between a finding and one scan that detected it.

    Findings are deliberately deduplicated (one row per underlying issue), but
    a deduplicated finding must still be attributable to *every* scan that
    detected it. Without this table an updated finding keeps only the
    ``scan_job_id`` of the scan that first created it, so a later assessment
    that re-detected the issue appears to have found nothing.

    ``first_detected`` / ``last_detected`` on the finding stay the global
    first-seen / last-seen; this row records the per-scan detection.
    """

    __tablename__ = "finding_detections"

    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    campaign_target_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("campaign_targets.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    detection_source: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    scanner_finding_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    detected_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint(
            "finding_id", "scan_job_id", name="uq_finding_detection_finding_job"
        ),
    )

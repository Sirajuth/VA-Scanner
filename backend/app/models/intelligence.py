"""Vulnerability intelligence and knowledge base models."""

import uuid
from datetime import datetime
from typing import List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDMixin


class KnowledgeBase(UUIDMixin, TimestampMixin, Base):
    """Local vulnerability intelligence / patch knowledge record."""

    __tablename__ = "knowledge_base"

    product: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    vendor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    affected_versions: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    fixed_version: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    cve_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    cwe_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    severity: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    remediation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    mitigation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    advisory_url: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    source: Mapped[str] = mapped_column(String(128), nullable=False, default="manual")
    confidence: Mapped[str] = mapped_column(String(32), nullable=False, default="medium")
    is_backport_aware: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_updated_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)


class AIAnalysisCache(UUIDMixin, TimestampMixin, Base):
    """Cache for AI-generated analysis results."""

    __tablename__ = "ai_analysis_cache"

    finding_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), nullable=True, index=True
    )
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    model: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    prompt_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    response_text: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)


class CveIntelligence(UUIDMixin, TimestampMixin, Base):
    """Normalized CVE vulnerability intelligence from external providers."""

    __tablename__ = "cve_intelligence"

    __table_args__ = (
        Index("ix_cve_intelligence_cve_id", "cve_id", unique=True),
        Index("ix_cve_intelligence_source_cve", "source", "cve_id"),
    )

    cve_id: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    published_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_modified_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    cvss_version: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    cvss_base_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cvss_severity: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    cwe_ids: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    cpe_criteria: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    affected_version_ranges: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    vendors_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    products_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    reference_urls: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    advisory_info: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    source: Mapped[str] = mapped_column(String(128), nullable=False, default="nvd")
    source_provenance: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    first_retrieved_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_retrieved_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    content_hash: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    raw_provider_metadata: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class CweCatalog(UUIDMixin, TimestampMixin, Base):
    """Authoritative CWE weakness catalog entries."""

    __tablename__ = "cwe_catalog"

    __table_args__ = (
        Index("ix_cwe_catalog_cwe_id", "cwe_id", unique=True),
    )

    cwe_id: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    weakness_category: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    reference_url: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    source: Mapped[str] = mapped_column(String(128), nullable=False, default="mitre")


class AffectedProduct(UUIDMixin, TimestampMixin, Base):
    """Product/version matching knowledge with CPE criteria and version ranges."""

    __tablename__ = "affected_products"

    __table_args__ = (
        Index("ix_affected_products_vendor_product", "vendor", "product"),
        Index("ix_affected_products_cpe", "cpe_identifier"),
    )

    cve_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    vendor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    product: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    cpe_identifier: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    version: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    version_ecosystem: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    version_range: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    version_start_including: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    version_start_excluding: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    version_end_including: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    version_end_excluding: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    matching_criteria: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    vulnerable_flag: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    assessment_status: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    evidence: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    source: Mapped[str] = mapped_column(String(128), nullable=False, default="nvd")
    source_provenance: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)


class EpssHistory(UUIDMixin, TimestampMixin, Base):
    """EPSS score history per CVE."""

    __tablename__ = "epss_history"

    __table_args__ = (
        Index("ix_epss_history_cve_id", "cve_id"),
        Index("ix_epss_history_score_date", "score_date"),
        UniqueConstraint("cve_id", "score_date", name="uq_epss_history_cve_date"),
    )

    cve_id: Mapped[str] = mapped_column(String(64), nullable=False)
    probability: Mapped[float] = mapped_column(Float, nullable=False)
    percentile: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    score_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    retrieval_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=datetime.utcnow, nullable=False
    )
    source: Mapped[str] = mapped_column(String(128), nullable=False, default="first")


class KevIntelligence(UUIDMixin, TimestampMixin, Base):
    """CISA Known Exploited Vulnerabilities catalog entries."""

    __tablename__ = "kev_intelligence"

    __table_args__ = (
        Index("ix_kev_intelligence_cve_id", "cve_id", unique=True),
        Index("ix_kev_intelligence_vendor_product", "vendor_project", "product"),
    )

    cve_id: Mapped[str] = mapped_column(String(64), nullable=False)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    date_added: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    due_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    required_action: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ransomware_campaign: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    vendor_project: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    product: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    vulnerability_name: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    short_description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    catalog_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    catalog_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    source_metadata: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    last_synchronized_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class IntelligenceSyncHistory(UUIDMixin, TimestampMixin, Base):
    """Provider synchronization run history and monitoring."""

    __tablename__ = "intelligence_sync_history"

    __table_args__ = (
        Index("ix_intelligence_sync_history_provider", "provider"),
        Index("ix_intelligence_sync_history_started_at", "started_at"),
    )

    provider: Mapped[str] = mapped_column(String(128), nullable=False)
    sync_type: Mapped[str] = mapped_column(String(64), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    records_fetched: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    records_inserted: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    records_updated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    records_skipped: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    last_checkpoint: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    execution_duration_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)


class FindingEnrichment(UUIDMixin, TimestampMixin, Base):
    """Finding enrichment independent from original scanner output."""

    __tablename__ = "finding_enrichment"

    __table_args__ = (
        Index("ix_finding_enrichment_finding_id", "finding_id", unique=True),
        Index("ix_finding_enrichment_cve_id", "cve_id"),
    )

    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
    )
    cve_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cvss_severity: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    epss_probability: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    kev_status: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    assessment_status: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    confidence_level: Mapped[str] = mapped_column(String(32), nullable=False, default="low")
    matching_evidence: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    provider_provenance: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    enrichment_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=datetime.utcnow, nullable=False
    )
    remediation_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    finding: Mapped["Finding"] = relationship("Finding", back_populates="enrichment")


# Add back-reference to Finding
from app.models.finding import Finding  # noqa: E402, F401

Finding.enrichment = relationship(
    "FindingEnrichment", back_populates="finding", cascade="all, delete-orphan", uselist=False
)


class FindingEnrichmentJob(UUIDMixin, TimestampMixin, Base):
    """Tracks an asynchronous batch finding-enrichment job.

    The Celery task updates this row as it processes each finding so the API can
    report progress and results without polling Celery's result backend.
    """

    __tablename__ = "finding_enrichment_jobs"

    __table_args__ = (
        Index("ix_finding_enrichment_jobs_status", "status"),
        Index("ix_finding_enrichment_jobs_started_at", "started_at"),
    )

    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=datetime.utcnow, nullable=False
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    total_findings: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    enriched: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    skipped_no_cve: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    requested_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    # JSON array of {finding_id, cve_id, status} result entries.
    results: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

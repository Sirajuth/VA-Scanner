"""Phase 7 — vulnerability intelligence & knowledge base tables.

Revision ID: 0006_phase7_intelligence
Revises: 0005_phase4_nmap
Create Date: 2026-12-03
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0006_phase7_intelligence"
down_revision: Union[str, None] = "0005_phase4_nmap"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _uuid_pk() -> sa.Column:
    return sa.Column(
        "id", postgresql.UUID(as_uuid=True), primary_key=True,
        server_default=sa.text("gen_random_uuid()"), nullable=False
    )


def _timestamps() -> list[sa.Column]:
    return [
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    ]


def upgrade() -> None:
    # CVE Intelligence
    op.create_table(
        "cve_intelligence",
        _uuid_pk(),
        sa.Column("cve_id", sa.String(64), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("published_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_modified_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cvss_version", sa.String(16), nullable=True),
        sa.Column("cvss_base_score", sa.Float(), nullable=True),
        sa.Column("cvss_severity", sa.String(32), nullable=True),
        sa.Column("cvss_vector", sa.String(1024), nullable=True),
        sa.Column("cwe_ids", sa.Text(), nullable=True),
        sa.Column("cpe_criteria", sa.Text(), nullable=True),
        sa.Column("affected_version_ranges", sa.Text(), nullable=True),
        sa.Column("vendors_json", sa.Text(), nullable=True),
        sa.Column("products_json", sa.Text(), nullable=True),
        sa.Column("reference_urls", sa.Text(), nullable=True),
        sa.Column("advisory_info", sa.Text(), nullable=True),
        sa.Column("source", sa.String(128), nullable=False, server_default="nvd"),
        sa.Column("source_provenance", sa.String(512), nullable=True),
        sa.Column("first_retrieved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_retrieved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("content_hash", sa.String(128), nullable=True),
        sa.Column("raw_provider_metadata", sa.Text(), nullable=True),
        *_timestamps(),
    )
    op.create_index("ix_cve_intelligence_cve_id", "cve_intelligence", ["cve_id"], unique=True)
    op.create_index("ix_cve_intelligence_source_cve", "cve_intelligence", ["source", "cve_id"])
    op.create_index("ix_cve_intelligence_published_date", "cve_intelligence", ["published_date"])
    op.create_index("ix_cve_intelligence_cvss_base_score", "cve_intelligence", ["cvss_base_score"])

    # CWE Catalog
    op.create_table(
        "cwe_catalog",
        _uuid_pk(),
        sa.Column("cwe_id", sa.String(64), nullable=False),
        sa.Column("name", sa.String(255), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("weakness_category", sa.String(128), nullable=True),
        sa.Column("reference_url", sa.String(2048), nullable=True),
        sa.Column("source", sa.String(128), nullable=False, server_default="mitre"),
        *_timestamps(),
    )
    op.create_index("ix_cwe_catalog_cwe_id", "cwe_catalog", ["cwe_id"], unique=True)

    # Affected Products
    op.create_table(
        "affected_products",
        _uuid_pk(),
        sa.Column("cve_id", sa.String(64), nullable=False),
        sa.Column("vendor", sa.String(255), nullable=True),
        sa.Column("product", sa.String(255), nullable=True),
        sa.Column("cpe_identifier", sa.String(1024), nullable=True),
        sa.Column("version", sa.String(255), nullable=True),
        sa.Column("version_ecosystem", sa.String(64), nullable=True),
        sa.Column("version_range", sa.Text(), nullable=True),
        sa.Column("version_start_including", sa.String(255), nullable=True),
        sa.Column("version_start_excluding", sa.String(255), nullable=True),
        sa.Column("version_end_including", sa.String(255), nullable=True),
        sa.Column("version_end_excluding", sa.String(255), nullable=True),
        sa.Column("matching_criteria", sa.Text(), nullable=True),
        sa.Column("vulnerable_flag", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("assessment_status", sa.String(32), nullable=False, server_default="unknown"),
        sa.Column("evidence", sa.Text(), nullable=True),
        sa.Column("source", sa.String(128), nullable=False, server_default="nvd"),
        sa.Column("source_provenance", sa.String(512), nullable=True),
        *_timestamps(),
    )
    op.create_index("ix_affected_products_cve_id", "affected_products", ["cve_id"])
    op.create_index("ix_affected_products_vendor", "affected_products", ["vendor"])
    op.create_index("ix_affected_products_product", "affected_products", ["product"])
    op.create_index("ix_affected_products_cpe", "affected_products", ["cpe_identifier"])
    op.create_index("ix_affected_products_vendor_product", "affected_products", ["vendor", "product"])

    # EPSS History
    op.create_table(
        "epss_history",
        _uuid_pk(),
        sa.Column("cve_id", sa.String(64), nullable=False),
        sa.Column("probability", sa.Float(), nullable=False),
        sa.Column("percentile", sa.Float(), nullable=True),
        sa.Column("score_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("retrieval_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source", sa.String(128), nullable=False, server_default="first"),
        *_timestamps(),
    )
    op.create_index("ix_epss_history_cve_id", "epss_history", ["cve_id"])
    op.create_index("ix_epss_history_score_date", "epss_history", ["score_date"])
    op.create_unique_constraint("uq_epss_history_cve_date", "epss_history", ["cve_id", "score_date"])

    # KEV Intelligence
    op.create_table(
        "kev_intelligence",
        _uuid_pk(),
        sa.Column("cve_id", sa.String(64), nullable=False),
        sa.Column("is_kev", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("date_added", sa.DateTime(timezone=True), nullable=True),
        sa.Column("due_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("required_action", sa.Text(), nullable=True),
        sa.Column("ransomware_campaign", sa.Boolean(), nullable=True),
        sa.Column("vendor_project", sa.String(255), nullable=True),
        sa.Column("product", sa.String(255), nullable=True),
        sa.Column("vulnerability_name", sa.String(512), nullable=True),
        sa.Column("short_description", sa.Text(), nullable=True),
        sa.Column("catalog_version", sa.String(64), nullable=True),
        sa.Column("catalog_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source_metadata", sa.Text(), nullable=True),
        sa.Column("last_synchronized_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
    )
    op.create_index("ix_kev_intelligence_cve_id", "kev_intelligence", ["cve_id"], unique=True)
    op.create_index("ix_kev_intelligence_vendor_product", "kev_intelligence", ["vendor_project", "product"])
    op.create_index("ix_kev_intelligence_date_added", "kev_intelligence", ["date_added"])

    # Intelligence Sync History
    op.create_table(
        "intelligence_sync_history",
        _uuid_pk(),
        sa.Column("provider", sa.String(128), nullable=False),
        sa.Column("sync_type", sa.String(64), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("records_fetched", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("records_inserted", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("records_updated", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("records_skipped", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_summary", sa.Text(), nullable=True),
        sa.Column("last_checkpoint", sa.String(512), nullable=True),
        sa.Column("execution_duration_seconds", sa.Float(), nullable=True),
        *_timestamps(),
    )
    op.create_index("ix_intelligence_sync_history_provider", "intelligence_sync_history", ["provider"])
    op.create_index("ix_intelligence_sync_history_started_at", "intelligence_sync_history", ["started_at"])
    op.create_index("ix_intelligence_sync_history_status", "intelligence_sync_history", ["status"])

    # Finding Enrichment
    op.create_table(
        "finding_enrichment",
        _uuid_pk(),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("cve_id", sa.String(64), nullable=True),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("cvss_severity", sa.String(32), nullable=True),
        sa.Column("cvss_vector", sa.String(1024), nullable=True),
        sa.Column("epss_probability", sa.Float(), nullable=True),
        sa.Column("epss_percentile", sa.Float(), nullable=True),
        sa.Column("kev_status", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("assessment_status", sa.String(32), nullable=False, server_default="unknown"),
        sa.Column("confidence_level", sa.String(32), nullable=False, server_default="low"),
        sa.Column("matching_evidence", sa.Text(), nullable=True),
        sa.Column("provider_provenance", sa.String(255), nullable=True),
        sa.Column("enrichment_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("remediation_summary", sa.Text(), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_finding_enrichment_finding_id", "finding_enrichment", ["finding_id"], unique=True)
    op.create_index("ix_finding_enrichment_cve_id", "finding_enrichment", ["cve_id"])
    op.create_index("ix_finding_enrichment_enrichment_timestamp", "finding_enrichment", ["enrichment_timestamp"])


def downgrade() -> None:
    op.drop_table("finding_enrichment")
    op.drop_table("intelligence_sync_history")
    op.drop_table("kev_intelligence")
    op.drop_table("epss_history")
    op.drop_table("affected_products")
    op.drop_table("cwe_catalog")
    op.drop_table("cve_intelligence")

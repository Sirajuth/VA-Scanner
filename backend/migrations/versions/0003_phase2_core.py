"""Phase 2 core tables: findings, scanner integrations, reports, KB, AI cache.

Revision ID: 0003_phase2_core
Revises: 0002_phase2
Create Date: 2026-12-01
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0003_phase2_core"
down_revision: Union[str, None] = "0002_phase2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _uuid_pk() -> sa.Column:
    return sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()"), nullable=False)


def _timestamps() -> list[sa.Column]:
    return [
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    ]


def upgrade() -> None:
    finding_severity = postgresql.ENUM("critical", "high", "medium", "low", "informational", name="finding_severity_enum", create_type=False)
    verification_status = postgresql.ENUM("unverified", "confirmed", "false_positive", "accepted_risk", name="verification_status_enum", create_type=False)
    bind = op.get_bind()
    finding_severity.create(bind, checkfirst=True)
    verification_status.create(bind, checkfirst=True)

    op.create_table(
        "scanner_integrations",
        _uuid_pk(),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("scanner_type", sa.String(64), nullable=False),
        sa.Column("version", sa.String(64), nullable=True),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("config_json", sa.Text(), nullable=True),
        sa.Column("last_health_check_at", sa.String(64), nullable=True),
        sa.Column("health_status", sa.String(32), nullable=False, server_default="unknown"),
        *_timestamps(),
    )
    op.create_index("ix_scanner_integrations_name", "scanner_integrations", ["name"], unique=True)
    op.create_index("ix_scanner_integrations_scanner_type", "scanner_integrations", ["scanner_type"])

    op.create_table(
        "scanner_profiles",
        _uuid_pk(),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("scanner_type", sa.String(64), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("profile_type", sa.String(64), nullable=False, server_default="full"),
        sa.Column("config_json", sa.Text(), nullable=True),
        sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
    )
    op.create_index("ix_scanner_profiles_name", "scanner_profiles", ["name"])
    op.create_index("ix_scanner_profiles_scanner_type", "scanner_profiles", ["scanner_type"])

    op.create_table(
        "findings",
        _uuid_pk(),
        sa.Column("campaign_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("campaign_target_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("scan_job_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("severity", finding_severity, nullable=False, server_default="informational"),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("cve_id", sa.String(64), nullable=True),
        sa.Column("cwe_id", sa.String(64), nullable=True),
        sa.Column("affected_asset", sa.String(1024), nullable=True),
        sa.Column("affected_service", sa.String(255), nullable=True),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(32), nullable=True),
        sa.Column("url", sa.String(2048), nullable=True),
        sa.Column("parameter", sa.String(512), nullable=True),
        sa.Column("detection_source", sa.String(128), nullable=False),
        sa.Column("scanner_finding_id", sa.String(255), nullable=True),
        sa.Column("evidence", sa.Text(), nullable=True),
        sa.Column("reproduction", sa.Text(), nullable=True),
        sa.Column("remediation", sa.Text(), nullable=True),
        sa.Column("verification_status", verification_status, nullable=False, server_default="unverified"),
        sa.Column("first_detected", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_detected", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["campaign_id"], ["assessment_campaigns.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["campaign_target_id"], ["campaign_targets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
    )
    for col in ["campaign_id", "campaign_target_id", "scan_job_id", "asset_id", "severity", "cve_id", "cwe_id", "detection_source", "verification_status"]:
        op.create_index(f"ix_findings_{col}", "findings", [col])

    op.create_table(
        "finding_evidences",
        _uuid_pk(),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("evidence_type", sa.String(64), nullable=False, server_default="text"),
        sa.Column("content", sa.Text(), nullable=True),
        sa.Column("file_path", sa.String(2048), nullable=True),
        sa.Column("checksum", sa.String(128), nullable=True),
        sa.Column("file_size_bytes", sa.Integer(), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_finding_evidences_finding_id", "finding_evidences", ["finding_id"])

    op.create_table(
        "vulnerability_references",
        _uuid_pk(),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source", sa.String(128), nullable=False),
        sa.Column("url", sa.String(2048), nullable=True),
        sa.Column("reference_id", sa.String(128), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_vulnerability_references_finding_id", "vulnerability_references", ["finding_id"])

    op.create_table(
        "knowledge_base",
        _uuid_pk(),
        sa.Column("product", sa.String(255), nullable=False),
        sa.Column("vendor", sa.String(255), nullable=True),
        sa.Column("affected_versions", sa.Text(), nullable=True),
        sa.Column("fixed_version", sa.String(255), nullable=True),
        sa.Column("cve_id", sa.String(64), nullable=True),
        sa.Column("cwe_id", sa.String(64), nullable=True),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("severity", sa.String(32), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("remediation", sa.Text(), nullable=True),
        sa.Column("mitigation", sa.Text(), nullable=True),
        sa.Column("advisory_url", sa.String(2048), nullable=True),
        sa.Column("source", sa.String(128), nullable=False, server_default="manual"),
        sa.Column("confidence", sa.String(32), nullable=False, server_default="medium"),
        sa.Column("is_backport_aware", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("last_updated_at", sa.String(64), nullable=True),
        *_timestamps(),
    )
    for col in ["product", "vendor", "cve_id", "cwe_id"]:
        op.create_index(f"ix_knowledge_base_{col}", "knowledge_base", [col])

    op.create_table(
        "reports",
        _uuid_pk(),
        sa.Column("campaign_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("report_type", sa.String(64), nullable=False, server_default="executive"),
        sa.Column("format", sa.String(16), nullable=False, server_default="pdf"),
        sa.Column("status", sa.String(32), nullable=False, server_default="pending"),
        sa.Column("file_path", sa.String(2048), nullable=True),
        sa.Column("checksum", sa.String(128), nullable=True),
        sa.Column("generated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["campaign_id"], ["assessment_campaigns.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["generated_by"], ["users.id"], ondelete="SET NULL"),
    )
    op.create_index("ix_reports_campaign_id", "reports", ["campaign_id"])

    op.create_table(
        "audit_logs",
        _uuid_pk(),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("action", sa.String(128), nullable=False),
        sa.Column("resource_type", sa.String(64), nullable=False),
        sa.Column("resource_id", sa.String(64), nullable=True),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("ip_address", sa.String(64), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["actor_id"], ["users.id"], ondelete="SET NULL"),
    )
    op.create_index("ix_audit_logs_actor_id", "audit_logs", ["actor_id"])
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"])
    op.create_index("ix_audit_logs_resource_type", "audit_logs", ["resource_type"])

    op.create_table(
        "ai_analysis_cache",
        _uuid_pk(),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("provider", sa.String(64), nullable=False),
        sa.Column("model", sa.String(128), nullable=True),
        sa.Column("prompt_hash", sa.String(128), nullable=False),
        sa.Column("response_text", sa.Text(), nullable=False),
        sa.Column("confidence", sa.String(32), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_ai_analysis_cache_finding_id", "ai_analysis_cache", ["finding_id"])
    op.create_index("ix_ai_analysis_cache_prompt_hash", "ai_analysis_cache", ["prompt_hash"])


def downgrade() -> None:
    op.drop_table("ai_analysis_cache")
    op.drop_table("audit_logs")
    op.drop_table("reports")
    op.drop_table("knowledge_base")
    op.drop_table("vulnerability_references")
    op.drop_table("finding_evidences")
    op.drop_table("findings")
    op.drop_table("scanner_profiles")
    op.drop_table("scanner_integrations")
    bind = op.get_bind()
    postgresql.ENUM(name="verification_status_enum").drop(bind, checkfirst=True)
    postgresql.ENUM(name="finding_severity_enum").drop(bind, checkfirst=True)

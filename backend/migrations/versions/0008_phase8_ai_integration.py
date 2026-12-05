"""Phase 8 — optional AI integration tables.

Revision ID: 0008_phase8_ai_integration
Revises: 0007_phase7_enrichment_jobs
Create Date: 2026-12-04

Adds AI provider configuration, immutable analysis-job snapshots and MCP call
audit logs. Existing Phase 1-7 tables and rows are untouched.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0008_phase8_ai_integration"
down_revision: Union[str, None] = "0007_phase7_enrichment_jobs"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _uuid_pk() -> sa.Column:
    return sa.Column(
        "id", postgresql.UUID(as_uuid=True), primary_key=True,
        server_default=sa.text("gen_random_uuid()"), nullable=False,
    )


def _timestamps() -> list:
    return [
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    ]


def upgrade() -> None:
    op.create_table(
        "ai_provider_config",
        _uuid_pk(),
        sa.Column("mode", sa.String(32), nullable=False, server_default="disabled"),
        # Local / private inference
        sa.Column("local_provider", sa.String(64), nullable=False, server_default="ollama"),
        sa.Column("local_base_url", sa.String(1024), nullable=True),
        sa.Column("local_model", sa.String(255), nullable=True),
        sa.Column("local_inference_type", sa.String(32), nullable=False, server_default="same_machine"),
        sa.Column("local_verify_tls", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("local_api_key_cipher", sa.Text(), nullable=True),
        sa.Column("local_api_key_last4", sa.String(8), nullable=True),
        sa.Column("local_allowed_hosts", sa.Text(), nullable=True),
        # Cloud inference
        sa.Column("cloud_provider", sa.String(64), nullable=False, server_default="openrouter"),
        sa.Column("cloud_base_url", sa.String(1024), nullable=True),
        sa.Column("cloud_model", sa.String(255), nullable=True),
        sa.Column("cloud_verify_tls", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("cloud_api_key_cipher", sa.Text(), nullable=True),
        sa.Column("cloud_api_key_last4", sa.String(8), nullable=True),
        sa.Column("cloud_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("cloud_approved", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("cloud_approved_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("cloud_approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cloud_approval_note", sa.Text(), nullable=True),
        # Data egress policy
        sa.Column("cloud_allowed_categories", sa.Text(), nullable=True),
        sa.Column("redaction_policy", sa.String(32), nullable=False, server_default="redact"),
        # Shared bounds
        sa.Column("max_context_tokens", sa.Integer(), nullable=False, server_default="8000"),
        sa.Column("max_output_tokens", sa.Integer(), nullable=False, server_default="1200"),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False, server_default="60"),
        sa.Column("max_active_jobs", sa.Integer(), nullable=False, server_default="2"),
        sa.Column("mcp_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        # Last connection test
        sa.Column("last_test_status", sa.String(32), nullable=True),
        sa.Column("last_test_message", sa.Text(), nullable=True),
        sa.Column("last_test_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["cloud_approved_by"], ["users.id"], ondelete="SET NULL"),
    )

    op.create_table(
        "ai_analysis_jobs",
        _uuid_pk(),
        sa.Column("analysis_type", sa.String(64), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="pending"),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("campaign_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("config_snapshot", sa.Text(), nullable=False),
        sa.Column("policy_snapshot", sa.Text(), nullable=True),
        sa.Column("requested_by", sa.String(128), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("result_json", sa.Text(), nullable=True),
        sa.Column("provenance_json", sa.Text(), nullable=True),
        sa.Column("data_categories_json", sa.Text(), nullable=True),
        sa.Column("usage_json", sa.Text(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("celery_task_id", sa.String(255), nullable=True),
        sa.Column("cancel_requested", sa.Boolean(), nullable=False, server_default=sa.false()),
        *_timestamps(),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["campaign_id"], ["assessment_campaigns.id"], ondelete="SET NULL"),
    )
    op.create_index("ix_ai_analysis_jobs_status", "ai_analysis_jobs", ["status"])
    op.create_index("ix_ai_analysis_jobs_created_at", "ai_analysis_jobs", ["created_at"])
    op.create_index("ix_ai_analysis_jobs_finding_id", "ai_analysis_jobs", ["finding_id"])
    op.create_index("ix_ai_analysis_jobs_campaign_id", "ai_analysis_jobs", ["campaign_id"])

    op.create_table(
        "ai_mcp_call_logs",
        _uuid_pk(),
        sa.Column("tool_name", sa.String(128), nullable=False),
        sa.Column("actor", sa.String(128), nullable=True),
        sa.Column("arguments_json", sa.Text(), nullable=True),
        sa.Column("authorized", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("allowed_tools", sa.Text(), nullable=True),
        sa.Column("result_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("status", sa.String(32), nullable=False, server_default="ok"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("data_categories_json", sa.Text(), nullable=True),
        *_timestamps(),
    )
    op.create_index("ix_ai_mcp_call_logs_tool", "ai_mcp_call_logs", ["tool_name"])
    op.create_index("ix_ai_mcp_call_logs_created_at", "ai_mcp_call_logs", ["created_at"])


def downgrade() -> None:
    op.drop_table("ai_mcp_call_logs")
    op.drop_table("ai_analysis_jobs")
    op.drop_table("ai_provider_config")
"""Phase 7 — asynchronous finding-enrichment job tracking.

Revision ID: 0007_phase7_enrichment_jobs
Revises: 0006_phase7_intelligence
Create Date: 2026-12-03

Adds ``finding_enrichment_jobs`` to track async batch enrichment runs. Existing
Phase 1-7 tables and rows are untouched.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0007_phase7_enrichment_jobs"
down_revision: Union[str, None] = "0006_phase7_intelligence"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _uuid_pk() -> sa.Column:
    return sa.Column(
        "id", postgresql.UUID(as_uuid=True), primary_key=True,
        server_default=sa.text("gen_random_uuid()"), nullable=False,
    )


def _timestamps() -> list[sa.Column]:
    return [
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    ]


def upgrade() -> None:
    op.create_table(
        "finding_enrichment_jobs",
        _uuid_pk(),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(32), nullable=False, server_default="pending"),
        sa.Column("total_findings", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("enriched", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("skipped_no_cve", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("failed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_summary", sa.Text(), nullable=True),
        sa.Column("requested_by", sa.String(128), nullable=True),
        sa.Column("results", sa.Text(), nullable=True),
        *_timestamps(),
    )
    op.create_index(
        "ix_finding_enrichment_jobs_status",
        "finding_enrichment_jobs", ["status"],
    )
    op.create_index(
        "ix_finding_enrichment_jobs_started_at",
        "finding_enrichment_jobs", ["started_at"],
    )


def downgrade() -> None:
    op.drop_table("finding_enrichment_jobs")
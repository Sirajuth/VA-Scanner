"""Phase 9 — reporting subsystem schema.

Revision ID: 0009_phase9_reporting
Revises: 0008_phase8_ai_integration
Create Date: 2026-12-05

Extends the existing ``reports`` table with immutable-snapshot, versioning,
filter and lifecycle metadata, and adds the ``report_artifacts`` table for
generated output files. Existing ``reports`` rows and columns are preserved;
no historical migration is edited.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0009_phase9_reporting"
down_revision: Union[str, None] = "0008_phase8_ai_integration"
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
    # --- Extend ``reports`` (all existing columns retained) -------------------
    op.add_column("reports", sa.Column("version", sa.Integer(), nullable=False, server_default="1"))
    op.add_column("reports", sa.Column("formats_json", sa.Text(), nullable=True))
    op.add_column("reports", sa.Column("filters_json", sa.Text(), nullable=True))
    op.add_column("reports", sa.Column("snapshot_meta_json", sa.Text(), nullable=True))
    op.add_column("reports", sa.Column("snapshot_path", sa.String(2048), nullable=True))
    op.add_column("reports", sa.Column("snapshot_checksum", sa.String(128), nullable=True))
    op.add_column("reports", sa.Column("summary_json", sa.Text(), nullable=True))
    op.add_column("reports", sa.Column("started_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("reports", sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("reports", sa.Column("celery_task_id", sa.String(255), nullable=True))
    op.add_column(
        "reports",
        sa.Column("cancel_requested", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column("reports", sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("reports", sa.Column("requested_by", sa.String(128), nullable=True))
    op.add_column("reports", sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))

    # Align the status default with the Phase 9 lifecycle ("queued"). This only
    # changes the default for future inserts; existing rows are untouched.
    op.alter_column("reports", "status", server_default="queued")

    op.create_index("ix_reports_status", "reports", ["status"])
    op.create_index("ix_reports_created_at", "reports", ["created_at"])
    op.create_index("ix_reports_celery_task_id", "reports", ["celery_task_id"])
    # Pre-existing reports all default to version 1. Give duplicates of the
    # same (campaign_id, report_type) distinct versions (oldest keeps 1) so the
    # unique index below can be created without deleting any report.
    op.execute(
        """
        WITH ranked AS (
            SELECT id,
                   row_number() OVER (
                       PARTITION BY campaign_id, report_type
                       ORDER BY created_at, id
                   ) AS rn
            FROM reports
            WHERE campaign_id IS NOT NULL
        )
        UPDATE reports r
        SET version = ranked.rn
        FROM ranked
        WHERE r.id = ranked.id AND ranked.rn > 1
        """
    )
    # Version uniqueness per campaign + report_type, only for campaign-scoped
    # reports. The partial index accommodates the nullable campaign_id.
    op.create_index(
        "uq_reports_campaign_type_version",
        "reports",
        ["campaign_id", "report_type", "version"],
        unique=True,
        postgresql_where=sa.text("campaign_id IS NOT NULL"),
    )

    # --- Generated report artifacts ------------------------------------------
    op.create_table(
        "report_artifacts",
        _uuid_pk(),
        sa.Column("report_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("format", sa.String(16), nullable=False),
        sa.Column("file_name", sa.String(255), nullable=False),
        sa.Column("file_path", sa.String(2048), nullable=False),
        sa.Column(
            "content_type",
            sa.String(128),
            nullable=False,
            server_default="application/octet-stream",
        ),
        sa.Column("size_bytes", sa.Integer(), nullable=True),
        sa.Column("checksum", sa.String(128), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["report_id"], ["reports.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_report_artifacts_report_id", "report_artifacts", ["report_id"])


def downgrade() -> None:
    op.drop_table("report_artifacts")

    op.drop_index("uq_reports_campaign_type_version", "reports")
    op.drop_index("ix_reports_celery_task_id", "reports")
    op.drop_index("ix_reports_created_at", "reports")
    op.drop_index("ix_reports_status", "reports")

    op.alter_column("reports", "status", server_default="pending")
    op.drop_column("reports", "expires_at")
    op.drop_column("reports", "requested_by")
    op.drop_column("reports", "retry_count")
    op.drop_column("reports", "cancel_requested")
    op.drop_column("reports", "celery_task_id")
    op.drop_column("reports", "completed_at")
    op.drop_column("reports", "started_at")
    op.drop_column("reports", "summary_json")
    op.drop_column("reports", "snapshot_checksum")
    op.drop_column("reports", "snapshot_path")
    op.drop_column("reports", "snapshot_meta_json")
    op.drop_column("reports", "filters_json")
    op.drop_column("reports", "formats_json")
    op.drop_column("reports", "version")

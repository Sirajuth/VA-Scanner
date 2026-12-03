"""Phase 3 — queue & orchestration fields for scan jobs.

Revision ID: 0004_phase3_queue
Revises: 0003_phase2_core
Create Date: 2026-12-02
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0004_phase3_queue"
down_revision: Union[str, None] = "0003_phase2_core"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "scan_jobs",
        sa.Column("queued_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "scan_jobs",
        sa.Column("celery_task_id", sa.String(255), nullable=True, index=True),
    )
    op.add_column(
        "scan_jobs",
        sa.Column("worker_name", sa.String(255), nullable=True),
    )
    op.add_column(
        "scan_jobs",
        sa.Column(
            "dispatch_state",
            sa.String(32),
            nullable=False,
            server_default="local",
            index=True,
        ),
    )
    op.add_column(
        "scan_jobs",
        sa.Column(
            "progress_state",
            sa.String(64),
            nullable=False,
            server_default="Created",
        ),
    )
    op.add_column(
        "scan_jobs",
        sa.Column(
            "retry_count",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column(
        "scan_jobs",
        sa.Column(
            "max_retries",
            sa.Integer(),
            nullable=False,
            server_default="2",
        ),
    )
    op.add_column(
        "scan_jobs",
        sa.Column(
            "parent_job_id",
            sa.dialects.postgresql.UUID(as_uuid=True),
            nullable=True,
            index=True,
        ),
    )
    op.add_column(
        "scan_jobs",
        sa.Column(
            "cancel_requested",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.add_column(
        "scan_jobs",
        sa.Column("config_json", sa.Text(), nullable=True),
    )
    op.create_foreign_key(
        "fk_scan_jobs_parent_job_id",
        "scan_jobs",
        "scan_jobs",
        ["parent_job_id"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    op.drop_constraint("fk_scan_jobs_parent_job_id", "scan_jobs", type_="foreignkey")
    op.drop_column("scan_jobs", "config_json")
    op.drop_column("scan_jobs", "cancel_requested")
    op.drop_column("scan_jobs", "parent_job_id")
    op.drop_column("scan_jobs", "max_retries")
    op.drop_column("scan_jobs", "retry_count")
    op.drop_column("scan_jobs", "progress_state")
    op.drop_column("scan_jobs", "dispatch_state")
    op.drop_column("scan_jobs", "worker_name")
    op.drop_column("scan_jobs", "celery_task_id")
    op.drop_column("scan_jobs", "queued_at")
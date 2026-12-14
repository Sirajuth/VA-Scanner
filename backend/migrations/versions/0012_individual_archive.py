"""Archive metadata for individual assessments.

Revision ID: 0012_individual_archive
Revises: 0011_finding_detections
Create Date: 2026-12-14

Individual assessments are backed by a ``campaign_targets`` row inside a
synthetic container campaign. Archiving must never delete that target row (it is
referenced by scan jobs, findings and detections), so the archive state is
recorded on the target itself. The columns are additive and nullable, so no
existing row is rewritten.

The saved run configuration is stored so "Run again" can reuse the exact
profile/config of the assessment instead of guessing it from the last job.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0012_individual_archive"
down_revision: Union[str, None] = "0011_finding_detections"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "campaign_targets",
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "campaign_targets",
        sa.Column("archive_reason", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "campaign_targets",
        sa.Column("saved_config_json", sa.Text(), nullable=True),
    )
    op.add_column(
        "campaign_targets",
        sa.Column("saved_profile", sa.String(length=64), nullable=True),
    )
    op.create_index(
        "ix_campaign_targets_archived_at",
        "campaign_targets",
        ["archived_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_campaign_targets_archived_at", table_name="campaign_targets")
    op.drop_column("campaign_targets", "saved_profile")
    op.drop_column("campaign_targets", "saved_config_json")
    op.drop_column("campaign_targets", "archive_reason")
    op.drop_column("campaign_targets", "archived_at")

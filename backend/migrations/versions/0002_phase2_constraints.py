"""Phase 2 — campaign target uniqueness and lookup indexes.

Revision ID: 0002_phase2
Revises: 0001_initial
Create Date: 2026-11-30
"""

from typing import Sequence, Union

from alembic import op

revision: str = "0002_phase2"
down_revision: Union[str, None] = "0001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Prevent duplicate asset associations and speed up common lookups."""

    op.execute(
        """
        DELETE FROM campaign_targets a
        USING campaign_targets b
        WHERE a.id < b.id
          AND a.campaign_id = b.campaign_id
          AND lower(trim(a.target)) = lower(trim(b.target))
        """
    )
    op.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS uq_campaign_targets_campaign_target
        ON campaign_targets (campaign_id, lower(trim(target)))
        """
    )


def downgrade() -> None:
    """Remove the Phase 2 constraints."""

    op.execute("DROP INDEX IF EXISTS uq_campaign_targets_campaign_target")
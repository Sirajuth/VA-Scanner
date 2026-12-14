"""Per-scan detection associations for deduplicated findings.

Revision ID: 0011_finding_detections
Revises: 0010_phase10_auth_rbac
Create Date: 2026-12-14

Findings stay deduplicated globally, but each scan that detected a finding is
now recorded in ``finding_detections``. Existing findings are backfilled from
their ``scan_job_id`` so no historical detection is lost.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0011_finding_detections"
down_revision: Union[str, None] = "0010_phase10_auth_rbac"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "finding_detections",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "finding_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "scan_job_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("scan_jobs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "campaign_target_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("campaign_targets.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("detection_source", sa.String(128), nullable=False),
        sa.Column("scanner_finding_id", sa.String(255), nullable=True),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint(
            "finding_id", "scan_job_id", name="uq_finding_detection_finding_job"
        ),
    )
    op.create_index(
        "ix_finding_detections_finding_id", "finding_detections", ["finding_id"]
    )
    op.create_index(
        "ix_finding_detections_scan_job_id", "finding_detections", ["scan_job_id"]
    )
    op.create_index(
        "ix_finding_detections_campaign_target_id",
        "finding_detections",
        ["campaign_target_id"],
    )
    op.create_index(
        "ix_finding_detections_detection_source",
        "finding_detections",
        ["detection_source"],
    )
    # Backfill: every finding's original scan is a detection.
    op.execute(
        """
        INSERT INTO finding_detections
            (id, finding_id, scan_job_id, campaign_target_id, detection_source,
             scanner_finding_id, detected_at, created_at, updated_at)
        SELECT gen_random_uuid(), f.id, f.scan_job_id, f.campaign_target_id,
               f.detection_source, f.scanner_finding_id, f.last_detected,
               now(), now()
        FROM findings f
        WHERE f.scan_job_id IS NOT NULL
        ON CONFLICT (finding_id, scan_job_id) DO NOTHING
        """
    )


def downgrade() -> None:
    op.drop_index(
        "ix_finding_detections_detection_source", table_name="finding_detections"
    )
    op.drop_index(
        "ix_finding_detections_campaign_target_id", table_name="finding_detections"
    )
    op.drop_index(
        "ix_finding_detections_scan_job_id", table_name="finding_detections"
    )
    op.drop_index(
        "ix_finding_detections_finding_id", table_name="finding_detections"
    )
    op.drop_table("finding_detections")

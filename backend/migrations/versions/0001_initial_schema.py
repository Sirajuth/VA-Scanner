"""Initial Phase 1 schema: users, assets, campaigns, targets, scan jobs and events.

Revision ID: 0001_initial
Revises:
Create Date: 2026-11-29

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _uuid_pk() -> sa.Column:
    return sa.Column(
        "id",
        postgresql.UUID(as_uuid=True),
        primary_key=True,
        server_default=sa.text("gen_random_uuid()"),
        nullable=False,
    )


def _timestamps() -> list:
    return [
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    ]


def upgrade() -> None:
    # pgcrypto extension required for gen_random_uuid() server default
    op.execute('CREATE EXTENSION IF NOT EXISTS pgcrypto')

    # Enum types
    asset_type = postgresql.ENUM(
        "host",
        "network",
        "web_application",
        "domain",
        "ip_range",
        name="asset_type_enum",
        create_type=False,
    )
    assessment_type = postgresql.ENUM(
        "host_network",
        "web_application",
        "combined",
        name="assessment_type_enum",
        create_type=False,
    )
    campaign_status = postgresql.ENUM(
        "draft",
        "queued",
        "running",
        "completed",
        "failed",
        "cancelled",
        name="campaign_status_enum",
        create_type=False,
    )
    target_status = postgresql.ENUM(
        "pending",
        "queued",
        "running",
        "completed",
        "failed",
        "cancelled",
        name="target_status_enum",
        create_type=False,
    )
    scan_job_status = postgresql.ENUM(
        "pending",
        "queued",
        "running",
        "completed",
        "failed",
        "cancelled",
        name="scan_job_status_enum",
        create_type=False,
    )

    for enum_type in (
        asset_type,
        assessment_type,
        campaign_status,
        target_status,
        scan_job_status,
    ):
        enum_type.create(op.get_bind(), checkfirst=True)

    # users
    op.create_table(
        "users",
        _uuid_pk(),
        sa.Column("email", sa.String(320), nullable=False),
        sa.Column("full_name", sa.String(255), nullable=True),
        sa.Column("hashed_password", sa.String(512), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column(
            "is_superuser", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
        *_timestamps(),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)

    # assets
    op.create_table(
        "assets",
        _uuid_pk(),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("asset_type", asset_type, nullable=False),
        sa.Column("identifier", sa.String(1024), nullable=False),
        sa.Column("description", sa.String(2000), nullable=True),
        sa.Column(
            "owner_id", postgresql.UUID(as_uuid=True), nullable=True
        ),
        sa.Column("tags", sa.String(1000), nullable=True),
        *_timestamps(),
    )
    op.create_index("ix_assets_name", "assets", ["name"], unique=False)
    op.create_index("ix_assets_identifier", "assets", ["identifier"], unique=False)
    op.create_foreign_key(
        "fk_assets_owner_id_users", "assets", "users", ["owner_id"], ["id"],
        ondelete="SET NULL",
    )

    # assessment_campaigns
    op.create_table(
        "assessment_campaigns",
        _uuid_pk(),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("assessment_type", assessment_type, nullable=False),
        sa.Column("status", campaign_status, nullable=False),
        sa.Column("owner_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
    )
    op.create_index(
        "ix_assessment_campaigns_name", "assessment_campaigns", ["name"], unique=False
    )
    op.create_index(
        "ix_assessment_campaigns_status",
        "assessment_campaigns",
        ["status"],
        unique=False,
    )
    op.create_foreign_key(
        "fk_campaigns_owner_id_users",
        "assessment_campaigns",
        "users",
        ["owner_id"],
        ["id"],
        ondelete="SET NULL",
    )

    # campaign_targets
    op.create_table(
        "campaign_targets",
        _uuid_pk(),
        sa.Column("campaign_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("target", sa.String(1024), nullable=False),
        sa.Column("status", target_status, nullable=False),
        sa.Column("scanner_profiles", sa.String(1000), nullable=True),
        sa.Column("position", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        *_timestamps(),
    )
    op.create_index(
        "ix_campaign_targets_campaign_id",
        "campaign_targets",
        ["campaign_id"],
        unique=False,
    )
    op.create_index(
        "ix_campaign_targets_status", "campaign_targets", ["status"], unique=False
    )
    op.create_foreign_key(
        "fk_campaign_targets_campaign_id",
        "campaign_targets",
        "assessment_campaigns",
        ["campaign_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_foreign_key(
        "fk_campaign_targets_asset_id",
        "campaign_targets",
        "assets",
        ["asset_id"],
        ["id"],
        ondelete="SET NULL",
    )

    # scan_jobs
    op.create_table(
        "scan_jobs",
        _uuid_pk(),
        sa.Column("campaign_target_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scanner_type", sa.String(64), nullable=False),
        sa.Column("profile", sa.String(128), nullable=False),
        sa.Column("status", scan_job_status, nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("raw_output_path", sa.String(2048), nullable=True),
        sa.Column("raw_output_checksum", sa.String(128), nullable=True),
        sa.Column("raw_output_size_bytes", sa.Integer(), nullable=True),
        *_timestamps(),
    )
    op.create_index(
        "ix_scan_jobs_campaign_target_id",
        "scan_jobs",
        ["campaign_target_id"],
        unique=False,
    )
    op.create_index(
        "ix_scan_jobs_scanner_type", "scan_jobs", ["scanner_type"], unique=False
    )
    op.create_index("ix_scan_jobs_status", "scan_jobs", ["status"], unique=False)
    op.create_foreign_key(
        "fk_scan_jobs_campaign_target_id",
        "scan_jobs",
        "campaign_targets",
        ["campaign_target_id"],
        ["id"],
        ondelete="CASCADE",
    )

    # scan_events
    op.create_table(
        "scan_events",
        _uuid_pk(),
        sa.Column("scan_job_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_scan_events_scan_job_id", "scan_events", ["scan_job_id"], unique=False
    )
    op.create_index(
        "ix_scan_events_event_type", "scan_events", ["event_type"], unique=False
    )
    op.create_foreign_key(
        "fk_scan_events_scan_job_id",
        "scan_events",
        "scan_jobs",
        ["scan_job_id"],
        ["id"],
        ondelete="CASCADE",
    )


def downgrade() -> None:
    op.drop_table("scan_events")
    op.drop_table("scan_jobs")
    op.drop_table("campaign_targets")
    op.drop_table("assessment_campaigns")
    op.drop_table("assets")
    op.drop_table("users")

    for enum_name in (
        "scan_job_status_enum",
        "target_status_enum",
        "campaign_status_enum",
        "assessment_type_enum",
        "asset_type_enum",
    ):
        postgresql.ENUM(name=enum_name).drop(op.get_bind(), checkfirst=True)
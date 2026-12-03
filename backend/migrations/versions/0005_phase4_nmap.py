"""Phase 4 — Nmap observation tables and scan job execution metadata.

Revision ID: 0005_phase4_nmap
Revises: 0004_phase3_queue
Create Date: 2026-12-02

Adds normalized observation tables (hosts, ports, NSE script results, artifacts)
plus the Nmap execution metadata columns on ``scan_jobs``. Existing rows are
preserved; new columns are nullable or have server defaults.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0005_phase4_nmap"
down_revision: Union[str, None] = "0004_phase3_queue"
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
    # --- scan_jobs execution metadata -------------------------------------
    op.add_column(
        "scan_jobs",
        sa.Column(
            "authorization_acknowledged",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.add_column(
        "scan_jobs",
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "scan_jobs",
        sa.Column("scanner_version", sa.String(64), nullable=True),
    )
    op.add_column(
        "scan_jobs",
        sa.Column("execution_metadata_json", sa.Text(), nullable=True),
    )

    # --- scan_hosts -------------------------------------------------------
    op.create_table(
        "scan_hosts",
        _uuid_pk(),
        sa.Column("scan_job_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("address", sa.String(128), nullable=False),
        sa.Column("address_type", sa.String(32), nullable=False, server_default="ipv4"),
        sa.Column("hostname", sa.String(255), nullable=True),
        sa.Column("hostnames_json", sa.Text(), nullable=True),
        sa.Column("status", sa.String(32), nullable=False, server_default="unknown"),
        sa.Column("state_reason", sa.String(128), nullable=True),
        sa.Column("mac_address", sa.String(64), nullable=True),
        sa.Column("vendor", sa.String(255), nullable=True),
        sa.Column("os_name", sa.String(255), nullable=True),
        sa.Column("os_family", sa.String(128), nullable=True),
        sa.Column("os_accuracy", sa.Integer(), nullable=True),
        sa.Column("os_cpe_json", sa.Text(), nullable=True),
        sa.Column("host_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("host_finished_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint("scan_job_id", "address", name="uq_scan_hosts_job_address"),
    )
    op.create_index("ix_scan_hosts_scan_job_id", "scan_hosts", ["scan_job_id"])
    op.create_index("ix_scan_hosts_address", "scan_hosts", ["address"])
    op.create_foreign_key(
        "fk_scan_hosts_scan_job_id",
        "scan_hosts",
        "scan_jobs",
        ["scan_job_id"],
        ["id"],
        ondelete="CASCADE",
    )


    # --- scan_ports -------------------------------------------------------
    op.create_table(
        "scan_ports",
        _uuid_pk(),
        sa.Column("scan_job_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_host_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("protocol", sa.String(16), nullable=False, server_default="tcp"),
        sa.Column("state", sa.String(32), nullable=False, server_default="unknown"),
        sa.Column("state_reason", sa.String(128), nullable=True),
        sa.Column("service_name", sa.String(128), nullable=True),
        sa.Column("product", sa.String(255), nullable=True),
        sa.Column("version", sa.String(255), nullable=True),
        sa.Column("extra_info", sa.String(512), nullable=True),
        sa.Column("cpe_json", sa.Text(), nullable=True),
        sa.Column("detection_method", sa.String(64), nullable=True),
        sa.Column("confidence", sa.Integer(), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint(
            "scan_host_id", "port", "protocol", name="uq_scan_ports_host_port_proto"
        ),
    )
    op.create_index("ix_scan_ports_scan_job_id", "scan_ports", ["scan_job_id"])
    op.create_index("ix_scan_ports_scan_host_id", "scan_ports", ["scan_host_id"])
    op.create_index("ix_scan_ports_port", "scan_ports", ["port"])
    op.create_foreign_key(
        "fk_scan_ports_scan_job_id",
        "scan_ports",
        "scan_jobs",
        ["scan_job_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_foreign_key(
        "fk_scan_ports_scan_host_id",
        "scan_ports",
        "scan_hosts",
        ["scan_host_id"],
        ["id"],
        ondelete="CASCADE",
    )

    # --- scan_script_results ---------------------------------------------
    op.create_table(
        "scan_script_results",
        _uuid_pk(),
        sa.Column("scan_job_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_host_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_port_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("script_id", sa.String(128), nullable=False),
        sa.Column("output", sa.Text(), nullable=True),
        sa.Column("elements_json", sa.Text(), nullable=True),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(16), nullable=True),
        sa.Column(
            "security_relevant", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
        sa.Column(
            "security_state", sa.String(32), nullable=False, server_default="unknown"
        ),
        *_timestamps(),
    )
    op.create_index(
        "ix_scan_script_results_scan_job_id", "scan_script_results", ["scan_job_id"]
    )
    op.create_index(
        "ix_scan_script_results_scan_host_id", "scan_script_results", ["scan_host_id"]
    )
    op.create_index(
        "ix_scan_script_results_scan_port_id", "scan_script_results", ["scan_port_id"]
    )
    op.create_index(
        "ix_scan_script_results_script_id", "scan_script_results", ["script_id"]
    )
    op.create_foreign_key(
        "fk_scan_script_results_scan_job_id",
        "scan_script_results",
        "scan_jobs",
        ["scan_job_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_foreign_key(
        "fk_scan_script_results_scan_host_id",
        "scan_script_results",
        "scan_hosts",
        ["scan_host_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_foreign_key(
        "fk_scan_script_results_scan_port_id",
        "scan_script_results",
        "scan_ports",
        ["scan_port_id"],
        ["id"],
        ondelete="CASCADE",
    )

    # --- scan_artifacts ---------------------------------------------------
    op.create_table(
        "scan_artifacts",
        _uuid_pk(),
        sa.Column("scan_job_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("kind", sa.String(64), nullable=False),
        sa.Column("file_path", sa.String(2048), nullable=False),
        sa.Column("file_name", sa.String(255), nullable=True),
        sa.Column(
            "content_type",
            sa.String(128),
            nullable=False,
            server_default="application/xml",
        ),
        sa.Column("checksum", sa.String(128), nullable=True),
        sa.Column("size_bytes", sa.Integer(), nullable=True),
        sa.Column("truncated", sa.Boolean(), nullable=False, server_default=sa.false()),
        *_timestamps(),
    )
    op.create_index("ix_scan_artifacts_scan_job_id", "scan_artifacts", ["scan_job_id"])
    op.create_index("ix_scan_artifacts_kind", "scan_artifacts", ["kind"])
    op.create_foreign_key(
        "fk_scan_artifacts_scan_job_id",
        "scan_artifacts",
        "scan_jobs",
        ["scan_job_id"],
        ["id"],
        ondelete="CASCADE",
    )


def downgrade() -> None:
    op.drop_table("scan_artifacts")
    op.drop_table("scan_script_results")
    op.drop_table("scan_ports")
    op.drop_table("scan_hosts")

    op.drop_column("scan_jobs", "execution_metadata_json")
    op.drop_column("scan_jobs", "scanner_version")
    op.drop_column("scan_jobs", "authorized_at")
    op.drop_column("scan_jobs", "authorization_acknowledged")

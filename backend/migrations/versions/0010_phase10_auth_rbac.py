"""Phase 10 — authentication RBAC support.

Revision ID: 0010_phase10_auth_rbac
Revises: 0009_phase9_reporting
Create Date: 2026-12-05

Adds the ``role`` column to ``users`` to drive role-based authorization
(viewer / operator / admin). Existing rows are backfilled to ``viewer`` (the
least-privileged role) so the default is fail-closed; the bootstrap
administrator created at startup is promoted to ``admin`` explicitly.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0010_phase10_auth_rbac"
down_revision: Union[str, None] = "0009_phase9_reporting"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("role", sa.String(32), nullable=False, server_default="viewer"),
    )
    op.create_index("ix_users_role", "users", ["role"])


def downgrade() -> None:
    op.drop_index("ix_users_role", "users")
    op.drop_column("users", "role")
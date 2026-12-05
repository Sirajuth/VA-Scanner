"""User model.

Users are the authenticated principals of the platform. The ``role`` column
drives role-based authorization (see :mod:`app.security`):

- ``admin``    -- full control, including AI/MCP administration.
- ``operator`` -- run and manage assessments, reports and findings.
- ``viewer``   -- read-only access to results and reports.
"""

from __future__ import annotations

from typing import Optional

from sqlalchemy import Boolean, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDMixin
from app.security import ROLE_VIEWER


class User(UUIDMixin, TimestampMixin, Base):
    """Application user account."""

    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    full_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    hashed_password: Mapped[str] = mapped_column(String(512), nullable=False)
    # Role-based access control: viewer | operator | admin.
    role: Mapped[str] = mapped_column(String(32), nullable=False, default=ROLE_VIEWER, server_default=ROLE_VIEWER)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_superuser: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
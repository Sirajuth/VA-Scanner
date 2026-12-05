"""Authentication and authorization dependencies (Phase 10).

``AUTH_ENABLED`` selects the security posture:

- ``True``  -- all guarded endpoints require a valid bearer token whose role
  satisfies the endpoint's requirement. Fail-closed: missing/invalid tokens are
  rejected.
- ``False`` -- the pre-Phase-10 open-access behavior is preserved (local
  development and the existing test suite). Guarded dependencies resolve to a
  synthetic "anonymous" principal with Administrator privilege so that all
  Phase 1-9 functionality continues to work unchanged.

Production deployments MUST set ``AUTH_ENABLED=true``.
"""

from __future__ import annotations

import logging
from typing import Optional
from uuid import UUID

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import settings
from app.db.session import get_db
from app.models.user import User
from app.security import ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER, decode_token, role_at_least

logger = logging.getLogger(__name__)

_bearer_scheme = HTTPBearer(auto_error=False)


class Principal:
    """The authenticated (or anonymous) caller identity."""

    def __init__(self, *, user_id: Optional[UUID], role: str, email: Optional[str] = None, authenticated: bool = True):
        self.user_id = user_id
        self.role = role
        self.email = email
        self.authenticated = authenticated


def _anonymous_admin() -> Principal:
    return Principal(user_id=None, role=ROLE_ADMIN, email="anonymous@local", authenticated=False)


def _extract_token(
    credentials: Optional[HTTPAuthorizationCredentials],
    x_api_token: Optional[str],
) -> Optional[str]:
    """Return the bearer token from the Authorization header or X-API-Token."""

    if credentials and credentials.credentials:
        return credentials.credentials
    if x_api_token:
        return x_api_token
    return None


def _resolve_user(db: Session, user_id: str) -> Optional[User]:
    try:
        return db.get(User, UUID(str(user_id)))
    except (ValueError, TypeError):
        return None


def get_current_principal(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
    x_api_token: Optional[str] = Header(default=None, alias="X-API-Token"),
) -> Principal:
    """Resolve the caller's Principal from a bearer token.

    When auth is disabled, returns an anonymous admin principal (open access).
    """

    if not settings.AUTH_ENABLED:
        return _anonymous_admin()

    token = _extract_token(credentials, x_api_token)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    claims = decode_token(token)
    if not claims or claims.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    role = str(claims.get("role", ROLE_VIEWER))
    if role not in (ROLE_VIEWER, ROLE_OPERATOR, ROLE_ADMIN):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Unknown role")
    return Principal(user_id=UUID(str(claims["sub"])), role=role)


def _require_role(required: str):
    """Build a dependency enforcing at least ``required`` privilege."""

    def _dependency(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> Principal:
        # Revalidate that the account is still active (revocation support).
        if principal.authenticated and principal.user_id is not None:
            user = _resolve_user(db, str(principal.user_id))
            if user is None or not user.is_active:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account disabled or removed")
            # Trust the DB role as authoritative (role changes take effect immediately).
            effective_role = user.role
        else:
            effective_role = principal.role
        if not role_at_least(effective_role, required):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires {required} privilege",
            )
        return principal

    return _dependency


require_viewer = _require_role(ROLE_VIEWER)
require_operator = _require_role(ROLE_OPERATOR)
require_admin = _require_role(ROLE_ADMIN)


_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def require_write(
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Principal:
    """Enforce ``operator`` privilege on state-changing HTTP methods.

    Applied as a router-level dependency on routers that mix read and write
    endpoints. GET/HEAD/OPTIONS only require ``viewer``; anything that mutates
    requires ``operator``. Fail-closed.
    """

    if request.method.upper() not in _MUTATING_METHODS:
        return principal
    effective_role = principal.role
    if principal.authenticated and principal.user_id is not None:
        user = _resolve_user(db, str(principal.user_id))
        if user is None or not user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account disabled or removed")
        effective_role = user.role
    if not role_at_least(effective_role, ROLE_OPERATOR):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Requires operator privilege to modify data",
        )
    return principal


def require_admin_write(
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Principal:
    """Enforce ``admin`` privilege on state-changing methods (config surfaces)."""

    if request.method.upper() not in _MUTATING_METHODS:
        return principal
    effective_role = principal.role
    if principal.authenticated and principal.user_id is not None:
        user = _resolve_user(db, str(principal.user_id))
        if user is None or not user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account disabled or removed")
        effective_role = user.role
    if not role_at_least(effective_role, ROLE_ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Requires administrator privilege",
        )
    return principal
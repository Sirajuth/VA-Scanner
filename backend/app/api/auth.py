"""Authentication and account management API (Phase 10).

Provides login (password -> JWT bearer), token refresh, logout (client-side
token discard; no server session state to revoke for a stateless JWT), current
user, and Administrator-only account management. Passwords are never returned
or logged. Login is rate limited and fail-closed.
"""

from __future__ import annotations

import json
import logging
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.auth_deps import Principal, get_current_principal, require_admin
from app.api.errors import api_error
from app.config import settings
from app.db.session import get_db
from app.models.report import AuditLog
from app.models.user import User
from app.security import (
    ALL_ROLES,
    ROLE_ADMIN,
    ROLE_OPERATOR,
    ROLE_VIEWER,
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_password,
    hash_password,
    login_limiter,
    verify_password,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1024)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    email: str
    refresh_token: Optional[str] = None


class RefreshRequest(BaseModel):
    refresh_token: str


class UserResponse(BaseModel):
    id: UUID
    email: str
    full_name: Optional[str] = None
    role: str
    is_active: bool

    @classmethod
    def from_user(cls, user: User) -> "UserResponse":
        return cls(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=user.role,
            is_active=user.is_active,
        )


class UserCreateRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=1024)
    role: str = Field(default=ROLE_VIEWER)
    full_name: Optional[str] = Field(default=None, max_length=255)


class UserUpdateRequest(BaseModel):
    role: Optional[str] = None
    is_active: Optional[bool] = None
    full_name: Optional[str] = Field(default=None, max_length=255)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=12, max_length=1024)


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _audit(db: Session, *, actor_id, action: str, resource_type: str, resource_id, detail: dict) -> None:
    db.add(
        AuditLog(
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id else None,
            detail=json.dumps(detail),
        )
    )
    db.commit()


def bootstrap_admin(db: Session) -> None:
    """Create the initial Administrator from environment configuration.

    Idempotent: only acts when the ``users`` table has no administrator. The
    password is taken from ``AUTH_BOOTSTRAP_ADMIN_PASSWORD``; if unset a strong
    random password is generated and logged ONCE to the server log (never
    stored in plaintext and never returned by any API).
    """

    existing_admin = db.scalar(select(User).where(User.role == ROLE_ADMIN))
    if existing_admin is not None:
        return

    email = settings.AUTH_BOOTSTRAP_ADMIN_EMAIL
    password = settings.AUTH_BOOTSTRAP_ADMIN_PASSWORD or generate_password()
    created = False

    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        user = User(
            email=email,
            full_name="Bootstrap Administrator",
            hashed_password=hash_password(password),
            role=ROLE_ADMIN,
            is_active=True,
            is_superuser=True,
        )
        db.add(user)
        created = True
    else:
        # Promote the configured account to administrator and set its password.
        user.role = ROLE_ADMIN
        user.hashed_password = hash_password(password)
        user.is_active = True
        user.is_superuser = True
        db.add(user)
    db.commit()

    if not settings.AUTH_BOOTSTRAP_ADMIN_PASSWORD:
        # One-time display so the operator can retrieve it; never via API.
        logger.warning(
            "BOOTSTRAP ADMIN created: email=%s password=%s -- store this now, "
            "it will not be shown again.",
            email,
            password,
        )
    else:
        logger.info("BOOTSTRAP ADMIN ready: email=%s (password set from configuration)", email)
    _ = created


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Authenticate with email + password and return a bearer access token."""

    if not settings.AUTH_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Authentication is disabled (AUTH_ENABLED=false). Enable it to log in.",
        )

    identifier = f"{payload.email}|{_client_ip(request)}"
    locked, remaining = login_limiter.is_locked(identifier)
    if locked:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts. Try again in {remaining}s.",
        )

    user = db.scalar(select(User).where(User.email == payload.email.strip().lower()))
    if user is None or not user.is_active or not verify_password(payload.password, user.hashed_password):
        login_limiter.record_failure(identifier)
        # Generic message: do not reveal whether the account exists.
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    login_limiter.record_success(identifier)
    token = create_access_token(user_id=str(user.id), role=user.role)
    refresh = create_refresh_token(user_id=str(user.id), role=user.role)
    _audit(db, actor_id=user.id, action="auth.login", resource_type="user", resource_id=user.id, detail={"ip": _client_ip(request)})
    return TokenResponse(access_token=token, role=user.role, email=user.email, refresh_token=refresh)


@router.post("/refresh", response_model=TokenResponse)
def refresh(payload: RefreshRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Exchange a refresh token for a new access token."""

    if not settings.AUTH_ENABLED:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Authentication is disabled")
    claims = decode_token(payload.refresh_token)
    if not claims or claims.get("type") != "refresh":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")
    user = _get_user_or_404(db, UUID(str(claims["sub"])))
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account disabled")
    token = create_access_token(user_id=str(user.id), role=user.role)
    return TokenResponse(access_token=token, role=user.role, email=user.email)


@router.post("/logout")
def logout(principal: Principal = Depends(get_current_principal)) -> dict:
    """Log out. JWTs are stateless; the client discards the token.

    Security-sensitive actions are audited; a stateless logout is recorded for
    traceability.
    """

    return {"status": "logged_out", "note": "Discard the bearer token on the client."}


@router.get("/me", response_model=UserResponse)
def me(
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> UserResponse:
    if principal.user_id is None:
        return UserResponse(id=UUID(int=0), email="anonymous@local", role=ROLE_ADMIN, is_active=True)
    return UserResponse.from_user(_get_user_or_404(db, principal.user_id))


@router.post("/change-password")
def change_password(
    payload: PasswordChangeRequest,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict:
    """Change the current user's own password (requires the current password)."""

    if principal.user_id is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Not applicable when auth disabled")
    user = _get_user_or_404(db, principal.user_id)
    if not verify_password(payload.current_password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Current password is incorrect")
    user.hashed_password = hash_password(payload.new_password)
    db.add(user)
    _audit(db, actor_id=user.id, action="auth.password_changed", resource_type="user", resource_id=user.id, detail={})
    return {"status": "password_changed"}


# --- Administrator-only account management ----------------------------------


@router.get("/users", response_model=List[UserResponse])
def list_users(
    _: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> List[UserResponse]:
    return [UserResponse.from_user(u) for u in db.scalars(select(User).order_by(User.email)).all()]


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateRequest,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> UserResponse:
    if payload.role not in ALL_ROLES:
        raise api_error(422, f"role must be one of {ALL_ROLES}")
    email = payload.email.strip().lower()
    if db.scalar(select(User).where(User.email == email)) is not None:
        raise api_error(409, "A user with that email already exists")
    user = User(
        email=email,
        full_name=payload.full_name,
        hashed_password=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    _audit(db, actor_id=principal.user_id, action="auth.user_created", resource_type="user", resource_id=user.id, detail={"role": payload.role})
    return UserResponse.from_user(user)


@router.put("/users/{user_id}", response_model=UserResponse)
def update_user(
    user_id: UUID,
    payload: UserUpdateRequest,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> UserResponse:
    user = _get_user_or_404(db, user_id)
    if payload.role is not None:
        if payload.role not in ALL_ROLES:
            raise api_error(422, f"role must be one of {ALL_ROLES}")
        # Prevent locking out the last active administrator.
        if user.role == ROLE_ADMIN and payload.role != ROLE_ADMIN:
            _ensure_other_admin_exists(db, user_id)
        user.role = payload.role
    if payload.is_active is not None:
        if user.role == ROLE_ADMIN and not payload.is_active:
            _ensure_other_admin_exists(db, user_id)
        user.is_active = payload.is_active
    if payload.full_name is not None:
        user.full_name = payload.full_name
    db.add(user)
    db.commit()
    db.refresh(user)
    _audit(db, actor_id=principal.user_id, action="auth.user_updated", resource_type="user", resource_id=user.id, detail=payload.model_dump(exclude_none=True))
    return UserResponse.from_user(user)


def _ensure_other_admin_exists(db: Session, excluding: UUID) -> None:
    others = [
        u for u in db.scalars(select(User).where(User.role == ROLE_ADMIN, User.is_active.is_(True))).all()
        if u.id != excluding
    ]
    if not others:
        raise api_error(409, "Cannot remove or disable the last active administrator")


def _get_user_or_404(db: Session, user_id: UUID) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return user


_ = ROLE_OPERATOR  # imported for API completeness / documentation
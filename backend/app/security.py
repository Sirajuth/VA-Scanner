"""Authentication and authorization primitives (Phase 10).

Password hashing uses the ``bcrypt`` library directly. The previously listed
``passlib[bcrypt]`` dependency is incompatible with ``bcrypt>=5`` (passlib 1.7.4
reads the removed ``bcrypt.__about__.__version__``), so hashing was silently
broken. bcrypt itself truncates input to 72 bytes by specification; we enforce
that explicitly rather than raising.

Tokens are signed JWTs (``python-jose``) carrying the user id and role. They are
short-lived bearer tokens held in memory by the client -- never in localStorage.
"""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional

import bcrypt
from jose import JWTError, jwt

from app.config import settings

# Roles (ordered least -> most privileged).
ROLE_VIEWER = "viewer"
ROLE_OPERATOR = "operator"
ROLE_ADMIN = "admin"
ALL_ROLES = (ROLE_VIEWER, ROLE_OPERATOR, ROLE_ADMIN)
_ROLE_RANK = {ROLE_VIEWER: 1, ROLE_OPERATOR: 2, ROLE_ADMIN: 3}

_BCRYPT_MAX_BYTES = 72


class PasswordHashError(ValueError):
    """Raised when a password cannot be hashed safely."""


def hash_password(password: str) -> str:
    """Hash ``password`` with bcrypt.

    bcrypt is limited to 72 bytes; longer passwords are pre-hashed with
    SHA-256 (hex) to avoid silent truncation -- a standard pre-image
    hardening step that keeps the effective input within bcrypt's block size.
    """

    if not isinstance(password, str) or not password:
        raise PasswordHashError("Password must be a non-empty string")
    encoded = password.encode("utf-8")
    if len(encoded) > _BCRYPT_MAX_BYTES:
        encoded = __import__("hashlib").sha256(encoded).hexdigest().encode("utf-8")
    return bcrypt.hashpw(encoded, bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Constant-time-ish verification of ``password`` against ``password_hash``.

    Returns False (never raises) for malformed hashes or wrong passwords.
    """

    if not password or not password_hash:
        return False
    try:
        encoded = password.encode("utf-8")
        if len(encoded) > _BCRYPT_MAX_BYTES:
            encoded = __import__("hashlib").sha256(encoded).hexdigest().encode("utf-8")
        return bcrypt.checkpw(encoded, password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def generate_password(length: int = 24) -> str:
    """Generate a cryptographically-random password (bootstrap admin)."""

    return secrets.token_urlsafe(length)


def create_access_token(*, user_id: str, role: str, expires_minutes: Optional[int] = None) -> str:
    """Create a signed, short-lived bearer access token."""

    minutes = expires_minutes if expires_minutes is not None else settings.AUTH_ACCESS_TOKEN_EXPIRE_MINUTES
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "role": role,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.AUTH_JWT_ALGORITHM)


def create_refresh_token(*, user_id: str, role: str) -> Optional[str]:
    """Create a refresh token, or None when refresh is disabled."""

    minutes = settings.AUTH_REFRESH_TOKEN_EXPIRE_MINUTES
    if not minutes or minutes <= 0:
        return None
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "role": role,
        "type": "refresh",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.AUTH_JWT_ALGORITHM)


def decode_token(token: str) -> Optional[Dict[str, object]]:
    """Decode and validate a token; return its claims or None if invalid."""

    if not token:
        return None
    try:
        return jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.AUTH_JWT_ALGORITHM],
            options={"require": ["sub", "role", "type", "exp"]},
        )
    except JWTError:
        return None


def role_at_least(role: str, required: str) -> bool:
    """Return True when ``role`` grants at least ``required`` privilege."""

    return _ROLE_RANK.get(role, 0) >= _ROLE_RANK.get(required, 99)


# --- Login rate limiting (in-process, fail-closed) ---------------------------


@dataclass
class _AttemptState:
    attempts: int = 0
    window_start: float = 0.0
    locked_until: float = 0.0


@dataclass
class LoginLimiter:
    """Sliding-window + lockout limiter for login attempts.

    Keyed by identity (email) and, when available, client IP. In-process state
    is acceptable for a single-node deployment; it fails closed (locks) rather
    than open under ambiguity.

    Thresholds are read from settings at call time so runtime configuration
    changes (and tests) take effect without recreating the singleton.
    """

    _state: Dict[str, _AttemptState] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def max_attempts(self) -> int:
        return settings.AUTH_LOGIN_MAX_ATTEMPTS

    @property
    def window_seconds(self) -> int:
        return settings.AUTH_LOGIN_WINDOW_SECONDS

    @property
    def lockout_seconds(self) -> int:
        return settings.AUTH_LOGIN_LOCKOUT_SECONDS

    def _key(self, identifier: str) -> str:
        return identifier.strip().lower()

    def is_locked(self, identifier: str) -> tuple[bool, int]:
        """Return (locked, seconds_remaining)."""

        key = self._key(identifier)
        with self._lock:
            st = self._state.get(key)
            if not st:
                return False, 0
            now = time.time()
            if st.locked_until and now < st.locked_until:
                return True, int(st.locked_until - now)
            # Expired lockout: reset.
            if st.locked_until and now >= st.locked_until:
                del self._state[key]
            return False, 0

    def record_failure(self, identifier: str) -> None:
        key = self._key(identifier)
        with self._lock:
            now = time.time()
            st = self._state.setdefault(key, _AttemptState())
            if not st.window_start or (now - st.window_start) > self.window_seconds:
                st.window_start = now
                st.attempts = 0
            st.attempts += 1
            if st.attempts >= self.max_attempts:
                st.locked_until = now + self.lockout_seconds

    def record_success(self, identifier: str) -> None:
        self._state.pop(self._key(identifier), None)

    def reset(self) -> None:
        with self._lock:
            self._state.clear()


login_limiter = LoginLimiter()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a or "", b or "")
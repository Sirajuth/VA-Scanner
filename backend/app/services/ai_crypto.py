"""Credential encryption helpers for AI provider configuration.

Provider API keys are never stored in plaintext and never returned to the
frontend. This module provides reversible encryption (Fernet, AES-128-CBC +
HMAC via ``cryptography``) keyed from ``AI_SECRET_KEY``.

If ``AI_SECRET_KEY`` is not configured, a non-reversible marker is stored so
that a credential can be *configured* (present/absent) without ever persisting
the plaintext value. Tests and fresh installs use this degraded mode; the
documentation instructs administrators to set ``AI_SECRET_KEY`` in production.
"""

from __future__ import annotations

import base64
import hashlib
import logging
from typing import Optional

from app.config import settings

logger = logging.getLogger(__name__)

_MISSING_PREFIX = "unavailable:"


class AICryptoError(Exception):
    """Raised when a credential cannot be encrypted or decrypted."""


def _derive_key(secret: str) -> bytes:
    """Derive a 32-byte Fernet key from the configured secret."""

    digest = hashlib.sha256(secret.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def _fernet():
    try:
        from cryptography.fernet import Fernet
    except ImportError as exc:  # pragma: no cover - cryptography is a transitive dep
        raise AICryptoError("cryptography package is not available") from exc
    return Fernet(_derive_key(settings.AI_SECRET_KEY))


def encrypt_secret(plaintext: Optional[str]) -> Optional[str]:
    """Encrypt a credential for storage. Returns ``None`` for empty input."""

    if not plaintext:
        return None
    if not settings.AI_SECRET_KEY:
        # Degraded mode: record presence without storing the value.
        logger.warning("AI_SECRET_KEY not configured; credential stored as unavailable marker")
        return f"{_MISSING_PREFIX}{len(plaintext)}"
    try:
        return _fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")
    except Exception as exc:  # noqa: BLE001
        raise AICryptoError(f"Credential encryption failed: {exc}") from exc


def decrypt_secret(cipher: Optional[str]) -> Optional[str]:
    """Decrypt a stored credential. Returns ``None`` if unavailable."""

    if not cipher:
        return None
    if cipher.startswith(_MISSING_PREFIX):
        return None
    if not settings.AI_SECRET_KEY:
        logger.error("AI_SECRET_KEY not configured; cannot decrypt stored credential")
        return None
    try:
        return _fernet().decrypt(cipher.encode("utf-8")).decode("utf-8")
    except Exception as exc:  # noqa: BLE001
        logger.error("Credential decryption failed: %s", exc)
        return None


def last4(plaintext: Optional[str]) -> Optional[str]:
    """Return the last four characters of a credential for display."""

    if not plaintext:
        return None
    return plaintext[-4:]
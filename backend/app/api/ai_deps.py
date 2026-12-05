"""Authorization dependency for AI administration (Phase 8).

This deployment has no runtime user-authentication boundary (the User model
exists but no auth middleware is wired). To enforce the Phase 8 requirement
that ONLY an authorized administrator may change AI mode, provider config,
cloud approval or data-sharing policy, AI settings mutations require a shared
admin token supplied via the ``X-AI-Admin-Token`` header.

Fail-closed behavior:
- If ``AI_ADMIN_TOKEN`` is configured, the presented token must match exactly.
- If ``AI_ADMIN_TOKEN`` is NOT configured, all mutation requests are REJECTED
  (403) -- the deployment must explicitly opt in to AI administration. This
  prevents an unauthenticated surface from silently enabling cloud processing.

Read-only endpoints (viewing current config, mode, status) do not require the
token so the UI can display the disabled-by-default state safely.
"""

from __future__ import annotations

import hmac
import logging
from typing import Optional

from fastapi import Header, HTTPException, status

from app.config import settings

logger = logging.getLogger(__name__)


def require_ai_admin(
    x_ai_admin_token: Optional[str] = Header(default=None),
) -> None:
    """Dependency enforcing administrator authorization for AI mutations."""

    expected = settings.AI_ADMIN_TOKEN
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "AI administration is locked: AI_ADMIN_TOKEN is not configured. "
                "Set AI_ADMIN_TOKEN to authorize AI settings changes."
            ),
        )
    if not x_ai_admin_token or not hmac.compare_digest(x_ai_admin_token, expected):
        logger.warning("Rejected unauthorized AI settings mutation attempt")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized: valid X-AI-Admin-Token header required",
        )
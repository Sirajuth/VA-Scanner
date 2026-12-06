"""Bounded, non-blocking scanner health probes shared by the scanner APIs.

The API container intentionally ships without scanner binaries, so the accurate
availability signal must come from a Celery worker that actually runs the
scanner. Health probes are dispatched to a dedicated lightweight ``control``
queue (served by ``control_worker``) so a saturated ``scans`` queue can never
make a healthy scanner look unreachable, and every probe is strictly bounded.

Returned messages are safe for display: internal exception text, broker URLs and
container hostnames are never included.
"""

from __future__ import annotations

import logging
from typing import Any, Dict

logger = logging.getLogger(__name__)

# Bounded probe budget. Kept small on purpose: the control queue has its own
# capacity, so this is a round-trip, not a scan.
PROBE_TIMEOUT_SECONDS = 8

# Never leak exception text / hostnames / broker URLs to the UI.
_UNAVAILABLE = "Scanner status unavailable"
_UNREACHABLE = "Scanner worker is not reachable"


def probe_scanner_health(task_name: str) -> Dict[str, Any]:
    """Return a sanitized health payload for one scanner.

    Distinguishes three outcomes for the UI:

    * available/unavailable -- a real probe result from the worker;
    * unknown -- the probe could not be completed (no worker reachable, broker
      down, or timed out), which must not be reported as "scanner unavailable".
    """

    try:
        from app.workers.celery_app import app as celery_app

        async_result = celery_app.send_task(task_name, queue="control")
        result = async_result.get(timeout=PROBE_TIMEOUT_SECONDS)
        if isinstance(result, dict):
            # Coerce to a display-safe message (the worker already returns
            # friendly text; never pass raw exception objects through).
            result = {
                "ok": bool(result.get("ok")),
                "message": str(result.get("message") or ""),
                "version": result.get("version"),
                "details": result.get("details") or {},
                "status": "available" if result.get("ok") else "unavailable",
            }
            return result
        # Unexpected payload shape -> treat as unknown, do not surface it.
        logger.warning("Unexpected health payload from %s", task_name)
        return _unknown(_UNAVAILABLE)
    except Exception:  # noqa: BLE001 - probe is best-effort and must never raise
        logger.warning("Health probe %s did not complete", task_name)
        return _unknown(_UNREACHABLE)


def _unknown(message: str) -> Dict[str, Any]:
    return {
        "ok": False,
        "message": message,
        "version": None,
        "details": {},
        "status": "unknown",
    }

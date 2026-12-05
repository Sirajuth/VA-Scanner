"""Celery tasks for optional AI analysis (Phase 8).

AI tasks are routed to a DEDICATED ``ai`` queue, isolated from the scanner
and intelligence queues so AI work can never starve scanner workers. Concurrency
is bounded independently (default 1) and retries are limited to transient
provider failures -- policy denials and auth errors are never retried.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict
from uuid import UUID

from celery import shared_task
from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.models.ai import AIAnalysisJob
from app.services.ai_providers import (
    AIProviderError,
    ProviderAuthError,
    ProviderUnavailableError,
    StructuredOutputError,
)
from app.services.ai_service import (
    AIModeDisabledError,
    execute_analysis,
)

logger = logging.getLogger(__name__)

# Error categories that are safe to retry (transient only).
RETRYABLE_CATEGORIES = {"provider_unavailable", "timeout"}


def _fail_job(db: Session, job: AIAnalysisJob, error: str) -> None:
    job.status = "failed"
    job.error_message = error[:2000]
    job.completed_at = datetime.now(timezone.utc)
    db.commit()


def _request_cancelled(job: AIAnalysisJob) -> bool:
    return bool(job.cancel_requested)


@shared_task(
    name="app.workers.ai_tasks.run_ai_analysis_task",
    bind=True,
    max_retries=2,
    default_retry_delay=30,
    autoretry_for=(),
)
def run_ai_analysis_task(self, *, job_id: str) -> Dict[str, Any]:
    """Execute an AI analysis job on the dedicated ``ai`` queue.

    Bounded retries apply only to transient provider failures. Policy denials,
    disabled mode, auth errors and malformed outputs fail immediately without
    retry (fail closed / no unsafe retries).
    """

    db: Session = SessionLocal()
    try:
        job = db.get(AIAnalysisJob, UUID(str(job_id)))
        if job is None:
            logger.error("AI job %s not found", job_id)
            return {"status": "failed", "reason": "job_not_found"}

        if _request_cancelled(job):
            job.status = "cancelled"
            job.completed_at = datetime.now(timezone.utc)
            db.commit()
            return {"status": "cancelled", "job_id": str(job.id)}

        job.status = "running"
        job.started_at = job.started_at or datetime.now(timezone.utc)
        db.commit()

        try:
            result = execute_analysis(db, job)
            return result
        except AIModeDisabledError as exc:
            _fail_job(db, job, f"AI disabled: {exc}")
            return {"status": "failed", "reason": "ai_disabled", "job_id": str(job.id)}
        except ProviderAuthError as exc:
            # Never retry auth failures.
            _fail_job(db, job, f"Provider auth error: {exc}")
            return {"status": "failed", "reason": "auth_error", "job_id": str(job.id)}
        except StructuredOutputError as exc:
            # Malformed model output: rejected safely, no retry of the same input.
            _fail_job(db, job, f"Malformed model output: {exc}")
            return {"status": "failed", "reason": "malformed_output", "job_id": str(job.id)}
        except AIProviderError as exc:
            if exc.category in RETRYABLE_CATEGORIES and self.request.retries < self.max_retries:
                raise self.retry(exc=exc)
            _fail_job(db, job, f"Provider error: {exc}")
            return {"status": "failed", "reason": exc.category, "job_id": str(job.id)}
        except Exception as exc:  # noqa: BLE001
            logger.exception("AI job %s crashed", job_id)
            _fail_job(db, job, str(exc))
            return {"status": "failed", "reason": "error", "job_id": str(job.id)}
    finally:
        db.close()
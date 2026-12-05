"""Celery tasks for report generation (Phase 9).

Report tasks are routed to a DEDICATED ``reports`` queue, isolated from the
scanner, intelligence and AI queues so report rendering can never consume
scanner worker slots. Concurrency is bounded low (default 1) for the 8 GB single
node. Transient failures are retried a bounded number of times; cancellation is
honored between renders.
"""

from __future__ import annotations

import logging
from typing import Any, Dict
from uuid import UUID

from celery import shared_task
from sqlalchemy.orm import Session

from app.config import settings
from app.db.session import SessionLocal
from app.services.reporting import service
from app.services.reporting.render import generate_report

logger = logging.getLogger(__name__)


@shared_task(
    name="app.workers.report_tasks.generate_report_task",
    bind=True,
    max_retries=settings.REPORT_MAX_RETRIES,
    default_retry_delay=30,
    autoretry_for=(),
)
def generate_report_task(self, *, report_id: str) -> Dict[str, Any]:
    """Generate all requested artifacts for a report on the ``reports`` queue."""

    db: Session = SessionLocal()
    try:
        report = service.get_report(db, UUID(str(report_id)))
        if report is None:
            logger.error("Report %s not found", report_id)
            return {"status": "failed", "reason": "report_not_found"}

        if report.cancel_requested:
            service.mark_cancelled(db, report)
            return {"status": "cancelled", "report_id": str(report.id)}

        report.celery_task_id = getattr(self.request, "id", None)
        db.commit()

        try:
            updated = generate_report(db, UUID(str(report_id)))
            return {"status": updated.status, "report_id": str(updated.id)}
        except service.ReportError as exc:
            service.mark_failed(db, report, str(exc))
            return {"status": "failed", "reason": "report_error", "report_id": str(report.id)}
        except Exception as exc:  # noqa: BLE001
            logger.exception("Report %s crashed", report_id)
            service.mark_failed(db, report, str(exc))
            return {"status": "failed", "reason": "error", "report_id": str(report.id)}
    finally:
        db.close()


@shared_task(
    name="app.workers.report_tasks.recover_stale_reports_task",
    ignore_result=True,
)
def recover_stale_reports_task() -> Dict[str, Any]:
    """Recover reports stuck in ``processing`` after a worker interruption."""

    db: Session = SessionLocal()
    try:
        recovered = service.recover_stale_processing(db)
        if recovered:
            logger.info("Recovered %d stale processing report(s)", recovered)
        return {"recovered": recovered}
    finally:
        db.close()
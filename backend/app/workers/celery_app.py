"""Celery application configuration for scan workers."""

import os

from celery import Celery

from app.config import settings

app = Celery(
    "va_scanner",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=[
        "app.workers.scan_tasks",
        "app.workers.intelligence_tasks",
    ],
)

app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    task_max_retries=3,
    worker_prefetch_multiplier=1,
    worker_concurrency=int(os.getenv("SCANNER_WORKER_CONCURRENCY", "1")),
    task_default_queue="scans",
    task_routes={
        "app.workers.scan_tasks.execute_scan_task": {"queue": "scans"},
        "app.workers.scan_tasks.dispatch_queued_jobs_task": {"queue": "scans"},
        "app.workers.scan_tasks.reconcile_jobs_task": {"queue": "scans"},
        "app.workers.scan_tasks.worker_health_task": {"queue": "scans"},
        "app.workers.intelligence_tasks.sync_nvd_task": {"queue": "intelligence"},
        "app.workers.intelligence_tasks.sync_kev_task": {"queue": "intelligence"},
        "app.workers.intelligence_tasks.sync_epss_task": {"queue": "intelligence"},
        "app.workers.intelligence_tasks.enrich_findings_batch_task": {"queue": "intelligence"},
        "app.workers.intelligence_tasks.sync_cwe_task": {"queue": "intelligence"},
    },
    task_time_limit=int(os.getenv("SCAN_TIMEOUT_SECONDS", "3600")),
    task_soft_time_limit=int(os.getenv("SCAN_SOFT_TIMEOUT_SECONDS", "3500")),
    result_expires=3600,
    task_store_errors_even_if_ignored=True,
    task_annotations={
        "app.workers.scan_tasks.execute_scan_task": {
            "rate_limit": int(os.getenv("SCANNER_TASK_RATE_LIMIT", "10")),
            "time_limit": int(os.getenv("SCAN_TIMEOUT_SECONDS", "3600")),
            "soft_time_limit": int(os.getenv("SCAN_SOFT_TIMEOUT_SECONDS", "3500")),
        },
    },
    broker_connection_retry_on_startup=True,
    worker_send_task_events=True,
    task_send_sent_event=True,
    beat_schedule={
        "dispatch-queued-jobs": {
            "task": "app.workers.scan_tasks.dispatch_queued_jobs_task",
            "schedule": 3.0,
        },
        "reconcile-jobs": {
            "task": "app.workers.scan_tasks.reconcile_jobs_task",
            "schedule": 60.0,
        },
        "sync-kev-catalog": {
            "task": "app.workers.intelligence_tasks.sync_kev_task",
            "schedule": 86400.0,  # Daily
        },
        "sync-epss-scores": {
            "task": "app.workers.intelligence_tasks.sync_epss_task",
            "schedule": 86400.0,  # Daily
        },
        "sync-cwe-catalog": {
            "task": "app.workers.intelligence_tasks.sync_cwe_task",
            "schedule": 604800.0,  # Weekly
        },
        "sync-nvd-incremental": {
            "task": "app.workers.intelligence_tasks.sync_nvd_task",
            "schedule": 43200.0,  # Every 12 hours
            "kwargs": {"incremental": True},
        },
    },
)


def init_celery() -> Celery:
    """Initialize and return the celery app."""
    return app


if __name__ == "__main__":
    app.start()

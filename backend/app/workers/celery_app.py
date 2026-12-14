"""Celery application configuration for scan workers."""

import os

from celery import Celery
from kombu import Queue

from app.config import settings

app = Celery(
    "va_scanner",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=[
        "app.workers.scan_tasks",
        "app.workers.intelligence_tasks",
        "app.workers.ai_tasks",
        "app.workers.report_tasks",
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
    # Explicit queue declarations isolate AI from scanner capacity.
    task_queues=(
        Queue("scans"),
        Queue("zap"),
        Queue("intelligence"),
        Queue("ai"),
        # Dedicated reporting queue so report rendering never consumes scanner
        # worker slots.
        Queue("reports"),
        # Dedicated lightweight health/status queue. Scanner health probes are
        # short tasks that must stay responsive even while long scans saturate
        # the "scans" queue, so they get their own capacity.
        Queue("control"),
    ),
    task_routes={
        "app.workers.scan_tasks.execute_scan_task": {"queue": "scans"},
        "app.workers.scan_tasks.execute_zap_scan_task": {"queue": "zap"},
        "app.workers.scan_tasks.dispatch_queued_jobs_task": {"queue": "scans"},
        "app.workers.scan_tasks.reconcile_jobs_task": {"queue": "scans"},
        "app.workers.scan_tasks.reconcile_zap_cleanup_task": {"queue": "control"},
        # Health probes run on the control queue so a saturated scans queue can
        # never make the UI report a healthy scanner as unreachable.
        "app.workers.scan_tasks.nmap_health_probe": {"queue": "control"},
        "app.workers.scan_tasks.nuclei_health_probe": {"queue": "control"},
        "app.workers.scan_tasks.zap_health_probe": {"queue": "control"},
        "app.workers.scan_tasks.worker_health_task": {"queue": "control"},
        "app.workers.intelligence_tasks.sync_nvd_task": {"queue": "intelligence"},
        "app.workers.intelligence_tasks.sync_kev_task": {"queue": "intelligence"},
        "app.workers.intelligence_tasks.sync_epss_task": {"queue": "intelligence"},
        "app.workers.intelligence_tasks.enrich_findings_batch_task": {"queue": "intelligence"},
        "app.workers.intelligence_tasks.sync_cwe_task": {"queue": "intelligence"},
        # AI tasks run on a DEDICATED queue, isolated from scanner capacity so
        # AI work can never starve scanner workers.
        "app.workers.ai_tasks.run_ai_analysis_task": {"queue": "ai"},
        "app.workers.report_tasks.generate_report_task": {"queue": "reports"},
        "app.workers.report_tasks.recover_stale_reports_task": {"queue": "reports"},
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
        "app.workers.scan_tasks.execute_zap_scan_task": {
            "time_limit": int(os.getenv("ZAP_ABSOLUTE_SAFETY_TIMEOUT_SECONDS", "7800")),
            "soft_time_limit": max(1, int(os.getenv("ZAP_ABSOLUTE_SAFETY_TIMEOUT_SECONDS", "7800")) - 300),
        },
        "app.workers.ai_tasks.run_ai_analysis_task": {
            "rate_limit": int(os.getenv("AI_TASK_RATE_LIMIT", "6")),
            "time_limit": int(os.getenv("AI_TIMEOUT_SECONDS", "120")),
            "soft_time_limit": int(os.getenv("AI_SOFT_TIMEOUT_SECONDS", "100")),
            "max_retries": int(os.getenv("AI_MAX_RETRIES", "2")),
        },
        "app.workers.report_tasks.generate_report_task": {
            "rate_limit": int(os.getenv("REPORT_TASK_RATE_LIMIT", "10")),
            "time_limit": int(os.getenv("REPORT_TIMEOUT_SECONDS", "900")),
            "soft_time_limit": int(os.getenv("REPORT_SOFT_TIMEOUT_SECONDS", "850")),
            "max_retries": int(os.getenv("REPORT_MAX_RETRIES", "1")),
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
        "reconcile-zap-cleanup": {
            "task": "app.workers.scan_tasks.reconcile_zap_cleanup_task",
            "schedule": 30.0,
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
        "recover-stale-reports": {
            "task": "app.workers.report_tasks.recover_stale_reports_task",
            "schedule": 1800.0,  # Every 30 minutes
        },
    },
)


def init_celery() -> Celery:
    """Initialize and return the celery app."""
    return app


if __name__ == "__main__":
    app.start()

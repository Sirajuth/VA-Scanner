"""Celery tasks for intelligence provider synchronization."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict

from celery import shared_task
from sqlalchemy import select

from app.config import settings
from app.db.session import SessionLocal
from app.models.intelligence import (
    FindingEnrichmentJob,
    IntelligenceSyncHistory,
)
from app.models.finding import Finding
from app.services.intelligence_providers import (
    NvdProvider,
    KevProvider,
    EpssProvider,
    CweProvider,
)
from app.services.intelligence_service import (
    is_sync_running,
    start_sync,
    complete_sync,
    fail_sync,
    sync_nvd_cves,
    sync_cwe_catalog,
    enrich_finding,
    sync_kev,
    sync_epss_for_cves,
)

logger = logging.getLogger(__name__)


@shared_task(
    name="app.workers.intelligence_tasks.sync_nvd_task",
    bind=True,
    max_retries=3,
    default_retry_delay=60,
)
def sync_nvd_task(self, *, incremental: bool = True) -> Dict[str, Any]:
    """Synchronize CVEs from NVD."""
    db = SessionLocal()
    try:
        if is_sync_running(db, "nvd"):
            return {"status": "skipped", "reason": "already_running"}

        sync_record = start_sync(db, "nvd", "incremental" if incremental else "initial")
        try:
            provider = NvdProvider(api_key=settings.NVD_API_KEY or None)
            result = sync_nvd_cves(db, provider, incremental=incremental)
            sync_record = complete_sync(db, sync_record, result)
            return {
                "status": "completed",
                "records_inserted": result.records_inserted,
                "records_updated": result.records_updated,
                "records_fetched": result.records_fetched,
                "errors": len(result.errors),
            }
        except Exception as exc:
            logger.exception("NVD sync failed")
            fail_sync(db, sync_record, str(exc))
            raise self.retry(exc=exc)
    finally:
        db.close()


@shared_task(
    name="app.workers.intelligence_tasks.sync_kev_task",
    bind=True,
    max_retries=3,
    default_retry_delay=60,
)
def sync_kev_task(self) -> Dict[str, Any]:
    """Synchronize the CISA KEV catalog."""
    db = SessionLocal()
    try:
        if is_sync_running(db, "kev"):
            return {"status": "skipped", "reason": "already_running"}

        sync_record = start_sync(db, "kev", "refresh")
        try:
            provider = KevProvider()
            result = sync_kev(db, provider)
            sync_record = complete_sync(db, sync_record, result)
            return {
                "status": "completed",
                "records_inserted": result.records_inserted,
                "records_updated": result.records_updated,
                "errors": len(result.errors),
            }
        except Exception as exc:
            logger.exception("KEV sync failed")
            fail_sync(db, sync_record, str(exc))
            raise self.retry(exc=exc)
    finally:
        db.close()


@shared_task(
    name="app.workers.intelligence_tasks.sync_epss_task",
    bind=True,
    max_retries=3,
    default_retry_delay=60,
)
def sync_epss_task(self, *, limit: int = 500) -> Dict[str, Any]:
    """Refresh EPSS scores for known CVEs."""
    db = SessionLocal()
    try:
        if is_sync_running(db, "epss"):
            return {"status": "skipped", "reason": "already_running"}

        sync_record = start_sync(db, "epss", "refresh")
        try:
            provider = EpssProvider()
            result = sync_epss_for_cves(db, provider, limit=limit)
            sync_record = complete_sync(db, sync_record, result)
            return {
                "status": "completed",
                "records_inserted": result.records_inserted,
                "records_updated": result.records_updated,
                "errors": len(result.errors),
            }
        except Exception as exc:
            logger.exception("EPSS sync failed")
            fail_sync(db, sync_record, str(exc))
            raise self.retry(exc=exc)
    finally:
        db.close()


@shared_task(
    name="app.workers.intelligence_tasks.enrich_findings_batch_task",
    bind=True,
    max_retries=0,
)
def enrich_findings_batch_task(
    self,
    *,
    job_id: str,
    finding_ids: List[str],
) -> Dict[str, Any]:
    """Asynchronously enrich a batch of findings.

    Progress and per-finding results are persisted to ``finding_enrichment_jobs``
    so the API can report status/results without polling Celery's result backend.
    Enrichment only reads local intelligence and writes to ``finding_enrichment``;
    original scanner findings are never mutated. A failure enriching one finding
    is recorded and does not abort the batch.
    """
    from uuid import UUID

    db = SessionLocal()
    try:
        job = db.get(FindingEnrichmentJob, UUID(job_id))
        if job is None:
            logger.error("Enrichment job %s not found", job_id)
            return {"status": "failed", "reason": "job_not_found"}

        job.status = "running"
        job.total_findings = len(finding_ids)
        db.commit()

        results: List[Dict[str, Any]] = []
        enriched = 0
        skipped_no_cve = 0
        failed = 0

        for raw_id in finding_ids:
            try:
                finding_id = UUID(str(raw_id))
            except (ValueError, TypeError):
                failed += 1
                results.append({"finding_id": str(raw_id), "cve_id": None, "status": "failed", "reason": "invalid_uuid"})
                continue

            finding = db.get(Finding, finding_id)
            if finding is None:
                failed += 1
                results.append({"finding_id": str(finding_id), "cve_id": None, "status": "failed", "reason": "not_found"})
                continue

            cve_id = (finding.cve_id or "").strip() or None
            if not cve_id:
                skipped_no_cve += 1
                results.append({"finding_id": str(finding_id), "cve_id": None, "status": "skipped_no_cve"})
                continue

            try:
                enrichment = enrich_finding(db, finding)
                if enrichment is not None:
                    enriched += 1
                    results.append({"finding_id": str(finding_id), "cve_id": cve_id, "status": "enriched"})
                else:
                    skipped_no_cve += 1
                    results.append({"finding_id": str(finding_id), "cve_id": cve_id, "status": "skipped_no_cve"})
            except Exception as exc:  # noqa: BLE001 - record and continue batch
                logger.warning("Enrichment failed for finding %s: %s", finding_id, exc)
                failed += 1
                results.append({"finding_id": str(finding_id), "cve_id": cve_id, "status": "failed", "reason": str(exc)[:200]})

        job.enriched = enriched
        job.skipped_no_cve = skipped_no_cve
        job.failed = failed
        job.results = json.dumps(results)
        job.completed_at = datetime.now(timezone.utc)
        job.status = "completed" if failed == 0 else "completed_with_errors"
        db.commit()

        return {
            "status": job.status,
            "job_id": job_id,
            "total": len(finding_ids),
            "enriched": enriched,
            "skipped_no_cve": skipped_no_cve,
            "failed": failed,
        }
    except Exception as exc:  # noqa: BLE001
        logger.exception("Batch enrichment job %s crashed", job_id)
        try:
            job = db.get(FindingEnrichmentJob, UUID(job_id))
            if job is not None:
                job.status = "failed"
                job.error_summary = str(exc)[:2000]
                job.completed_at = datetime.now(timezone.utc)
                db.commit()
        except Exception:  # noqa: BLE001
            db.rollback()
        return {"status": "failed", "job_id": job_id, "error": str(exc)[:500]}
    finally:
        db.close()


@shared_task(
    name="app.workers.intelligence_tasks.sync_cwe_task",
    bind=True,
    max_retries=2,
    default_retry_delay=120,
)
def sync_cwe_task(self) -> Dict[str, Any]:
    """Refresh the CWE weakness catalog from the authoritative MITRE source."""
    db = SessionLocal()
    try:
        if is_sync_running(db, "cwe"):
            return {"status": "skipped", "reason": "already_running"}

        sync_record = start_sync(db, "cwe", "refresh")
        try:
            provider = CweProvider()
            result = sync_cwe_catalog(db, provider)
            sync_record = complete_sync(db, sync_record, result)
            return {
                "status": "completed",
                "records_inserted": result.records_inserted,
                "records_updated": result.records_updated,
                "records_fetched": result.records_fetched,
                "errors": len(result.errors),
            }
        except Exception as exc:
            logger.exception("CWE sync failed")
            fail_sync(db, sync_record, str(exc))
            raise self.retry(exc=exc)
    finally:
        db.close()

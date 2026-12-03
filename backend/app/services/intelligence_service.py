"""Intelligence synchronization and finding enrichment service."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from sqlalchemy import select, func
from sqlalchemy.orm import Session

from app.models.intelligence import (
    CveIntelligence,
    CweCatalog,
    EpssHistory,
    FindingEnrichment,
    IntelligenceSyncHistory,
    KevIntelligence,
    AffectedProduct,
)
from app.models.finding import Finding
from app.services.intelligence_providers import (
    NvdProvider,
    KevProvider,
    EpssProvider,
    ProviderResult,
    normalize_cve_id,
)
from app.services.version_matching import (
    DetectedProduct,
    matches_affected_product,
    AssessmentResult,
    AssessmentStatus,
)

logger = logging.getLogger(__name__)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def start_sync(
    db: Session,
    provider: str,
    sync_type: str = "incremental",
) -> IntelligenceSyncHistory:
    """Record the start of a provider synchronization."""
    record = IntelligenceSyncHistory(
        provider=provider,
        sync_type=sync_type,
        started_at=utcnow(),
        status="running",
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def complete_sync(
    db: Session,
    sync_record: IntelligenceSyncHistory,
    result: ProviderResult,
    *,
    status: str = "completed",
) -> IntelligenceSyncHistory:
    """Update a sync record with completion details."""
    sync_record.completed_at = utcnow()
    sync_record.status = status
    sync_record.records_fetched = result.records_fetched
    sync_record.records_inserted = result.records_inserted
    sync_record.records_updated = result.records_updated
    sync_record.records_skipped = result.records_skipped
    sync_record.error_count = len(result.errors)
    sync_record.error_summary = "; ".join(result.errors[:10]) if result.errors else None
    sync_record.last_checkpoint = result.last_checkpoint
    if sync_record.started_at:
        duration = (sync_record.completed_at - sync_record.started_at).total_seconds()
        sync_record.execution_duration_seconds = duration
    db.commit()
    db.refresh(sync_record)
    return sync_record


def fail_sync(
    db: Session,
    sync_record: IntelligenceSyncHistory,
    error: str,
) -> IntelligenceSyncHistory:
    """Mark a sync record as failed."""
    sync_record.completed_at = utcnow()
    sync_record.status = "failed"
    sync_record.error_count = 1
    sync_record.error_summary = error[:2000]
    if sync_record.started_at:
        duration = (sync_record.completed_at - sync_record.started_at).total_seconds()
        sync_record.execution_duration_seconds = duration
    db.commit()
    db.refresh(sync_record)
    return sync_record


def is_sync_running(db: Session, provider: str) -> bool:
    """Check if a sync for the provider is already running (overlapping guard)."""
    running = db.scalar(
        select(func.count(IntelligenceSyncHistory.id)).where(
            IntelligenceSyncHistory.provider == provider,
            IntelligenceSyncHistory.status == "running",
        )
    )
    return int(running or 0) > 0


STALE_SYNC_THRESHOLD_SECONDS = 1800  # 30 min: an HTTP-synced provider cannot outlive this


def fail_stale_syncs(
    db: Session,
    *,
    provider: Optional[str] = None,
    max_age_seconds: int = STALE_SYNC_THRESHOLD_SECONDS,
) -> int:
    """Mark orphaned 'running' syncs as failed.

    A provider sync triggered over HTTP is bounded by the request timeout, so a
    'running' record older than ``max_age_seconds`` is orphaned (its process died
    or the request timed out). Without reconciliation it would permanently block
    the provider through the overlapping-sync guard.

    Returns the number of stale records reconciled.
    """
    cutoff = utcnow() - timedelta(seconds=max_age_seconds)
    stmt = select(IntelligenceSyncHistory).where(
        IntelligenceSyncHistory.status == "running",
        IntelligenceSyncHistory.started_at < cutoff,
    )
    if provider:
        stmt = stmt.where(IntelligenceSyncHistory.provider == provider)

    reconciled = 0
    for record in db.scalars(stmt).all():
        record.status = "failed"
        record.completed_at = utcnow()
        record.error_count = 1
        record.error_summary = (
            "Reconciled as failed: sync exceeded maximum runtime and was orphaned "
            "(no completion recorded)."
        )
        reconciled += 1
    if reconciled:
        db.commit()
        logger.warning("Reconciled %d stale intelligence sync(s)", reconciled)
    return reconciled


# --- NVD Synchronization ----------------------------------------------------

def _json_safe(value):
    """Best-effort JSON-safe conversion for stored metadata."""
    if isinstance(value, dict):
        return value
    return value


def sync_nvd_cves(
    db: Session,
    provider: NvdProvider,
    *,
    incremental: bool = True,
    max_results: int = 2000,
) -> ProviderResult:
    """Synchronize CVEs from NVD into cve_intelligence + affected_products."""
    last_checkpoint = None
    last_mod_start = None
    if incremental:
        # Look for last successful NVD checkpoint
        last_success = db.scalar(
            select(IntelligenceSyncHistory).where(
                IntelligenceSyncHistory.provider == "nvd",
                IntelligenceSyncHistory.status == "completed",
            ).order_by(IntelligenceSyncHistory.started_at.desc()).limit(1)
        )
        if last_success and last_success.last_checkpoint:
            try:
                last_mod_start = datetime.fromisoformat(last_success.last_checkpoint)
            except ValueError:
                last_mod_start = None

    if incremental and last_mod_start is not None:
        result = provider.fetch_incremental(last_mod_start=last_mod_start, max_results=max_results)
    else:
        # Initial sync (bounded sample)
        cutoff = utcnow() - timedelta(days=30)
        result = provider.fetch_incremental(last_mod_start=cutoff, max_results=min(max_results, 200))

    records = result.metadata.get("records", [])
    for record in records:
        # Upsert CVE intelligence
        existing = db.scalar(
            select(CveIntelligence).where(CveIntelligence.cve_id == record.cve_id)
        )
        if existing:
            existing.description = record.description or existing.description
            existing.published_date = record.published_date or existing.published_date
            existing.last_modified_date = record.last_modified_date or existing.last_modified_date
            existing.cvss_version = record.cvss_version or existing.cvss_version
            existing.cvss_base_score = record.cvss_base_score if record.cvss_base_score is not None else existing.cvss_base_score
            existing.cvss_severity = record.cvss_severity or existing.cvss_severity
            existing.cvss_vector = record.cvss_vector or existing.cvss_vector
            existing.cwe_ids = json.dumps(record.cwe_ids) if record.cwe_ids else existing.cwe_ids
            existing.cpe_criteria = json.dumps(record.cpe_criteria) if record.cpe_criteria else existing.cpe_criteria
            existing.affected_version_ranges = json.dumps(record.affected_version_ranges) if record.affected_version_ranges else existing.affected_version_ranges
            existing.vendors_json = json.dumps(record.vendors) if record.vendors else existing.vendors_json
            existing.products_json = json.dumps(record.products) if record.products else existing.products_json
            existing.reference_urls = json.dumps(record.reference_urls) if record.reference_urls else existing.reference_urls
            existing.last_retrieved_at = utcnow()
            existing.content_hash = record.content_hash
            result.records_updated += 1
        else:
            cve = CveIntelligence(
                cve_id=record.cve_id,
                description=record.description,
                published_date=record.published_date,
                last_modified_date=record.last_modified_date,
                cvss_version=record.cvss_version,
                cvss_base_score=record.cvss_base_score,
                cvss_severity=record.cvss_severity,
                cvss_vector=record.cvss_vector,
                cwe_ids=json.dumps(record.cwe_ids) if record.cwe_ids else None,
                cpe_criteria=json.dumps(record.cpe_criteria) if record.cpe_criteria else None,
                affected_version_ranges=json.dumps(record.affected_version_ranges) if record.affected_version_ranges else None,
                vendors_json=json.dumps(record.vendors) if record.vendors else None,
                products_json=json.dumps(record.products) if record.products else None,
                reference_urls=json.dumps(record.reference_urls) if record.reference_urls else None,
                advisory_info=json.dumps(record.advisory_info),
                source="nvd",
                first_retrieved_at=utcnow(),
                last_retrieved_at=utcnow(),
                content_hash=record.content_hash,
            )
            db.add(cve)
            result.records_inserted += 1
        db.flush()

        # Upsert affected products
        for vr in record.affected_version_ranges:
            criteria = vr.get("criteria", "")
            vendor = vr.get("vendor", "")
            product = vr.get("product", "")
            cpe_identifier = criteria
            # Avoid heavy duplicates: dedup by (cve_id, cpe_identifier)
            existing_ap = db.scalar(
                select(AffectedProduct).where(
                    AffectedProduct.cve_id == record.cve_id,
                    AffectedProduct.cpe_identifier == cpe_identifier,
                )
            )
            if existing_ap:
                existing_ap.version_start_including = vr.get("version_start_including")
                existing_ap.version_start_excluding = vr.get("version_start_excluding")
                existing_ap.version_end_including = vr.get("version_end_including")
                existing_ap.version_end_excluding = vr.get("version_end_excluding")
                existing_ap.vulnerable_flag = True
                continue
            db.add(AffectedProduct(
                cve_id=record.cve_id,
                vendor=vendor or None,
                product=product or None,
                cpe_identifier=cpe_identifier,
                version=vr.get("version"),
                version_ecosystem=None,
                version_range=json.dumps(vr),
                version_start_including=vr.get("version_start_including"),
                version_start_excluding=vr.get("version_start_excluding"),
                version_end_including=vr.get("version_end_including"),
                version_end_excluding=vr.get("version_end_excluding"),
                matching_criteria=json.dumps(vr),
                vulnerable_flag=True,
                assessment_status="unknown",
                source="nvd",
            ))
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        result.errors.append(f"DB commit error: {exc}")
        logger.exception("NVD sync DB commit failed")
    return result


# --- KEV Synchronization ----------------------------------------------------

def sync_kev(
    db: Session,
    provider: KevProvider,
) -> ProviderResult:
    """Synchronize the CISA KEV catalog."""
    result = provider.fetch_catalog()
    records: List = result.metadata.get("records", [])
    catalog_version = result.metadata.get("catalog_version")
    catalog_date_raw = result.metadata.get("catalog_date")
    catalog_date = None
    if catalog_date_raw:
        try:
            catalog_date = datetime.fromisoformat(catalog_date_raw)
        except ValueError:
            catalog_date = None

    for rec in records:
        existing = db.scalar(
            select(KevIntelligence).where(KevIntelligence.cve_id == rec.cve_id)
        )
        if existing:
            existing.is_kev = True
            existing.date_added = rec.date_added
            existing.due_date = rec.due_date
            existing.required_action = rec.required_action
            existing.ransomware_campaign = rec.ransomware_campaign
            existing.vendor_project = rec.vendor_project
            existing.product = rec.product
            existing.vulnerability_name = rec.vulnerability_name
            existing.short_description = rec.short_description
            existing.catalog_version = catalog_version
            existing.catalog_date = catalog_date
            existing.last_synchronized_at = utcnow()
            result.records_updated += 1
        else:
            db.add(KevIntelligence(
                cve_id=rec.cve_id,
                is_kev=True,
                date_added=rec.date_added,
                due_date=rec.due_date,
                required_action=rec.required_action,
                ransomware_campaign=rec.ransomware_campaign,
                vendor_project=rec.vendor_project,
                product=rec.product,
                vulnerability_name=rec.vulnerability_name,
                short_description=rec.short_description,
                catalog_version=catalog_version,
                catalog_date=catalog_date,
                last_synchronized_at=utcnow(),
            ))
            result.records_inserted += 1
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        result.errors.append(f"DB commit error: {exc}")
        logger.exception("KEV sync DB commit failed")
    return result


# --- EPSS Synchronization ---------------------------------------------------

def sync_epss_for_cves(
    db: Session,
    provider: EpssProvider,
    *,
    cve_ids: Optional[List[str]] = None,
    limit: int = 500,
) -> ProviderResult:
    """Refresh EPSS scores for a bounded list of CVEs."""
    if cve_ids is None:
        # Refresh CVEs that already have intelligence (bounded sample)
        cve_rows = db.scalars(
            select(CveIntelligence.cve_id).order_by(
                CveIntelligence.published_date.desc()
            ).limit(limit)
        ).all()
        cve_ids = list(cve_rows)
    result = provider.fetch_batch(cve_ids)
    records: List = result.metadata.get("records", [])
    for rec in records:
        # Dedup by CVE + score_date
        existing = db.scalar(
            select(EpssHistory).where(
                EpssHistory.cve_id == rec.cve_id,
                EpssHistory.score_date == rec.score_date,
            )
        )
        if existing:
            existing.probability = rec.probability
            existing.percentile = rec.percentile
            existing.retrieval_timestamp = utcnow()
            result.records_updated += 1
        else:
            db.add(EpssHistory(
                cve_id=rec.cve_id,
                probability=rec.probability,
                percentile=rec.percentile,
                score_date=rec.score_date,
                retrieval_timestamp=utcnow(),
                source="first",
            ))
            result.records_inserted += 1
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        result.errors.append(f"DB commit error: {exc}")
        logger.exception("EPSS sync DB commit failed")
    return result


# --- Finding Enrichment -----------------------------------------------------

def get_latest_epss(db: Session, cve_id: str) -> Optional[EpssHistory]:
    return db.scalar(
        select(EpssHistory).where(EpssHistory.cve_id == cve_id)
        .order_by(EpssHistory.score_date.desc().nullslast()).limit(1)
    )


def get_kev_entry(db: Session, cve_id: str) -> Optional[KevIntelligence]:
    return db.scalar(
        select(KevIntelligence).where(KevIntelligence.cve_id == cve_id)
    )


def get_cve_intelligence(db: Session, cve_id: str) -> Optional[CveIntelligence]:
    return db.scalar(
        select(CveIntelligence).where(CveIntelligence.cve_id == cve_id)
    )


def enrich_finding(
    db: Session,
    finding: Finding,
    *,
    nvd_provider: Optional[NvdProvider] = None,
) -> Optional[FindingEnrichment]:
    """Enrich a finding from local intelligence.

    Never overwrites original scanner output; writes to finding_enrichment.
    Idempotent: re-running updates the existing enrichment record.
    """
    cve_id = normalize_cve_id(finding.cve_id or "")
    if not cve_id:
        return None

    cve = get_cve_intelligence(db, cve_id)
    epss = get_latest_epss(db, cve_id)
    kev = get_kev_entry(db, cve_id)

    cvss_score = cve.cvss_base_score if cve else None
    cvss_severity = cve.cvss_severity if cve else None
    cvss_vector = cve.cvss_vector if cve else None
    epss_prob = epss.probability if epss else None
    epss_pct = epss.percentile if epss else None
    kev_status = bool(kev and kev.is_kev)

    assessment_status = AssessmentStatus.UNKNOWN
    confidence = "low"
    matching_evidence = None
    remediation_summary = None

    if cve:
        # Attempt version-aware assessment using scan_port product evidence
        detected = _detect_product_from_finding(db, finding)
        affected_rows = db.scalars(
            select(AffectedProduct).where(AffectedProduct.cve_id == cve_id)
        ).all()
        best: Optional[AssessmentResult] = None
        if detected is not None and affected_rows:
            for ap in affected_rows:
                criteria = {
                    "vendor": ap.vendor,
                    "product": ap.product,
                    "cpe_identifier": ap.cpe_identifier,
                    "version": ap.version,
                    "version_start_including": ap.version_start_including,
                    "version_start_excluding": ap.version_start_excluding,
                    "version_end_including": ap.version_end_including,
                    "version_end_excluding": ap.version_end_excluding,
                }
                ecosystem = ap.version_ecosystem or "semver"
                assessment = matches_affected_product(detected, criteria, ecosystem=ecosystem)
                if best is None or _status_rank(assessment.status) > _status_rank(best.status):
                    best = assessment
            if best is not None:
                assessment_status = best.status
                confidence = best.confidence
                matching_evidence = json.dumps(best.evidence)
        elif affected_rows:
            # Product evidence missing: potentially affected at best
            assessment_status = AssessmentStatus.POTENTIALLY_AFFECTED
            confidence = "low"

    # Remediation from NVD advisory / KEV required action
    if kev and kev.required_action:
        remediation_summary = kev.required_action
    elif cve and cve.reference_urls:
        try:
            refs = json.loads(cve.reference_urls)
            if refs:
                remediation_summary = f"Refer to vendor advisory: {refs[0]}"
        except (json.JSONDecodeError, TypeError):
            pass

    existing = db.scalar(
        select(FindingEnrichment).where(FindingEnrichment.finding_id == finding.id)
    )
    if existing:
        existing.cve_id = cve_id
        existing.cvss_score = cvss_score
        existing.cvss_severity = cvss_severity
        existing.cvss_vector = cvss_vector
        existing.epss_probability = epss_prob
        existing.epss_percentile = epss_pct
        existing.kev_status = kev_status
        existing.assessment_status = assessment_status
        existing.confidence_level = confidence
        existing.matching_evidence = matching_evidence
        existing.enrichment_timestamp = utcnow()
        existing.remediation_summary = remediation_summary
        existing.provider_provenance = "nvd,kev,epss"
        db.commit()
        db.refresh(existing)
        return existing

    enrichment = FindingEnrichment(
        finding_id=finding.id,
        cve_id=cve_id,
        cvss_score=cvss_score,
        cvss_severity=cvss_severity,
        cvss_vector=cvss_vector,
        epss_probability=epss_prob,
        epss_percentile=epss_pct,
        kev_status=kev_status,
        assessment_status=assessment_status,
        confidence_level=confidence,
        matching_evidence=matching_evidence,
        provider_provenance="nvd,kev,epss",
        enrichment_timestamp=utcnow(),
        remediation_summary=remediation_summary,
    )
    db.add(enrichment)
    db.commit()
    db.refresh(enrichment)
    return enrichment


def _status_rank(status: str) -> int:
    return {
        AssessmentStatus.CONFIRMED_AFFECTED: 4,
        AssessmentStatus.POTENTIALLY_AFFECTED: 3,
        AssessmentStatus.NEEDS_REVIEW: 2,
        AssessmentStatus.UNKNOWN: 1,
        AssessmentStatus.NOT_AFFECTED: 0,
    }.get(status, 0)


def _detect_product_from_finding(db: Session, finding: Finding) -> Optional[DetectedProduct]:
    """Extract product/version evidence from a finding (never fabricate)."""
    # Prefer scan_port product/version for network findings
    if finding.scan_job_id:
        from app.models.nmap import ScanPort, ScanHost
        row = db.execute(
            select(ScanPort.product, ScanPort.version, ScanPort.cpe_json)
            .join(ScanHost, ScanHost.id == ScanPort.scan_host_id)
            .where(ScanHost.scan_job_id == finding.scan_job_id)
            .limit(1)
        ).first()
        if row:
            product, version, cpe_json = row
            cpe = None
            if cpe_json:
                try:
                    cpe_list = json.loads(cpe_json)
                    if isinstance(cpe_list, list) and cpe_list:
                        cpe = cpe_list[0]
                except (json.JSONDecodeError, TypeError):
                    cpe = None
            return DetectedProduct(
                vendor=None,
                product=product,
                version=version,
                cpe=cpe,
                detection_source="nmap",
                confidence="medium",
            )
    return None


def sync_cwe_catalog(db: Session, provider) -> ProviderResult:
    """Populate the CWE catalog from the authoritative MITRE catalog.

    Idempotent: existing CWE IDs are updated in place, new ones inserted.
    Names/descriptions are stored verbatim from MITRE — never synthesized.
    """
    result = provider.fetch_catalog()
    if result.errors and not result.metadata.get("records"):
        return result

    records = result.metadata.get("records", [])
    inserted = 0
    updated = 0
    for rec in records:
        existing = db.scalar(
            select(CweCatalog).where(CweCatalog.cwe_id == rec.cwe_id)
        )
        if existing:
            existing.name = rec.name
            existing.description = rec.description
            existing.weakness_category = rec.weakness_category
            existing.reference_url = rec.reference_url
            existing.source = "mitre"
            updated += 1
        else:
            db.add(CweCatalog(
                cwe_id=rec.cwe_id,
                name=rec.name,
                description=rec.description,
                weakness_category=rec.weakness_category,
                reference_url=rec.reference_url,
                source="mitre",
            ))
            inserted += 1

    result.records_inserted = inserted
    result.records_updated = updated
    try:
        db.commit()
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        result.errors.append(f"DB commit error: {exc}")
        logger.exception("CWE catalog DB commit failed")
    return result

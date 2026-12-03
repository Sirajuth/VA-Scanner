"""Intelligence and knowledge base API endpoints."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.db.session import get_db
from app.models.finding import Finding
from app.models.intelligence import (
    AffectedProduct,
    CveIntelligence,
    CweCatalog,
    EpssHistory,
    FindingEnrichment,
    IntelligenceSyncHistory,
    KevIntelligence,
    FindingEnrichmentJob,
)
from app.schemas.common import PaginationMeta, PaginatedResponse
from app.services.intelligence_providers import (
    NvdProvider,
    KevProvider,
    EpssProvider,
    CweProvider,
    normalize_cve_id,
    normalize_cwe_id,
)
from app.services.intelligence_service import (
    enrich_finding,
    is_sync_running,
    start_sync,
    complete_sync,
    fail_sync,
    fail_stale_syncs,
    sync_cwe_catalog,
    sync_nvd_cves,
    sync_kev,
    sync_epss_for_cves,
)
from app.services.correlation import correlate_findings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/intelligence", tags=["intelligence"])


# --- Schemas ----------------------------------------------------------------


class CveSearchResponse(BaseModel):
    cve_id: str
    description: Optional[str]
    cvss_version: Optional[str]
    cvss_base_score: Optional[float]
    cvss_severity: Optional[str]
    cvss_vector: Optional[str]
    cwe_ids: Optional[str]  # JSON array
    published_date: Optional[datetime]
    last_modified_date: Optional[datetime]
    # The ORM columns are ``vendors_json`` / ``products_json`` (JSON-encoded
    # arrays). Expose them to clients under the simpler ``vendors`` /
    # ``products`` names while still accepting either on input.
    vendors: Optional[str] = Field(
        default=None,
        validation_alias=AliasChoices("vendors", "vendors_json"),
        serialization_alias="vendors",
    )
    products: Optional[str] = Field(
        default=None,
        validation_alias=AliasChoices("products", "products_json"),
        serialization_alias="products",
    )
    reference_urls: Optional[str]
    source: str

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)


class CveDetailResponse(CveSearchResponse):
    cpe_criteria: Optional[str]
    affected_version_ranges: Optional[str]
    advisory_info: Optional[str]
    source_provenance: Optional[str]
    first_retrieved_at: Optional[datetime]
    last_retrieved_at: Optional[datetime]
    content_hash: Optional[str]


class EpssResponse(BaseModel):
    cve_id: str
    probability: float
    percentile: Optional[float]
    score_date: Optional[datetime]

    model_config = ConfigDict(from_attributes=True)


class KevResponse(BaseModel):
    cve_id: str
    date_added: Optional[datetime]
    due_date: Optional[datetime]
    required_action: Optional[str]
    ransomware_campaign: Optional[bool]
    vendor_project: Optional[str]
    product: Optional[str]
    vulnerability_name: Optional[str]
    short_description: Optional[str]

    model_config = ConfigDict(from_attributes=True)


class SyncHistoryResponse(BaseModel):
    id: UUID
    provider: str
    sync_type: str
    started_at: datetime
    completed_at: Optional[datetime]
    status: str
    records_fetched: int
    records_inserted: int
    records_updated: int
    records_skipped: int
    error_count: int
    error_summary: Optional[str]
    last_checkpoint: Optional[str]
    execution_duration_seconds: Optional[float]

    model_config = ConfigDict(from_attributes=True)


class SyncStatusResponse(BaseModel):
    nvd: dict
    kev: dict
    epss: dict
    cwe: dict


class EnrichmentResponse(BaseModel):
    finding_id: UUID
    cve_id: Optional[str]
    cvss_score: Optional[float]
    cvss_severity: Optional[str]
    cvss_vector: Optional[str]
    epss_probability: Optional[float]
    epss_percentile: Optional[float]
    kev_status: bool
    assessment_status: str
    confidence_level: str
    matching_evidence: Optional[str]
    provider_provenance: Optional[str]
    enrichment_timestamp: datetime
    remediation_summary: Optional[str]

    model_config = ConfigDict(from_attributes=True)


class EnrichRequest(BaseModel):
    finding_ids: List[UUID] = Field(max_length=100)


class CorrelatedObservation(BaseModel):
    """One scanner observation contributing to a correlation cluster."""

    finding_id: UUID
    title: str
    severity: str
    detection_source: str
    cve_id: Optional[str]
    affected_asset: Optional[str]
    port: Optional[int]
    protocol: Optional[str]
    url: Optional[str]
    verification_status: str


class CorrelationClusterResponse(BaseModel):
    """A cluster of scanner findings that share a CVE and asset identity."""

    cluster_id: str
    cve_id: Optional[str]
    asset_identity: Optional[str]
    observation_count: int
    observations: List[CorrelatedObservation]


class CorrelationResponse(BaseModel):
    clusters: List[CorrelationClusterResponse]
    total_clusters: int
    correlated_findings: int


class EnrichmentJobRequest(BaseModel):
    finding_ids: List[UUID] = Field(max_length=500)


class EnrichmentJobResponse(BaseModel):
    id: UUID
    status: str
    total_findings: int
    enriched: int
    skipped_no_cve: int
    failed: int
    error_summary: Optional[str]
    started_at: datetime
    completed_at: Optional[datetime]
    results: Optional[str]

    model_config = ConfigDict(from_attributes=True)


class SyncTriggerRequest(BaseModel):
    provider: str = Field(pattern="^(nvd|kev|epss|cwe)$")
    sync_type: str = Field(default="incremental", pattern="^(initial|incremental|refresh)$")


class AssessmentRequest(BaseModel):
    vendor: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    cpe: Optional[str] = None
    ecosystem: str = Field(default="semver", pattern="^(semver|python|pypi|pip|pep440|debian|deb|rpm|el|rhel)$")


class AssessmentResponse(BaseModel):
    status: str
    confidence: str
    evidence: dict
    explanation: str


class CweCatalogResponse(BaseModel):
    cwe_id: str
    name: Optional[str]
    description: Optional[str]
    weakness_category: Optional[str]
    reference_url: Optional[str]
    source: str

    model_config = ConfigDict(from_attributes=True)


class AffectedProductResponse(BaseModel):
    id: UUID
    cve_id: str
    vendor: Optional[str]
    product: Optional[str]
    cpe_identifier: Optional[str]
    version: Optional[str]
    version_ecosystem: Optional[str]
    version_start_including: Optional[str]
    version_start_excluding: Optional[str]
    version_end_including: Optional[str]
    version_end_excluding: Optional[str]
    assessment_status: str
    source: str

    model_config = ConfigDict(from_attributes=True)


# --- Intelligence Status ----------------------------------------------------


@router.get("/status", response_model=SyncStatusResponse)
def get_intelligence_status(db: Session = Depends(get_db)):
    """Get provider health and last successful synchronization."""
    providers = {}

    for provider_name in ["nvd", "kev", "epss", "cwe"]:
        last_success = db.scalar(
            select(IntelligenceSyncHistory)
            .where(
                IntelligenceSyncHistory.provider == provider_name,
                IntelligenceSyncHistory.status == "completed",
            )
            .order_by(IntelligenceSyncHistory.started_at.desc())
            .limit(1)
        )
        last_attempt = db.scalar(
            select(IntelligenceSyncHistory)
            .where(IntelligenceSyncHistory.provider == provider_name)
            .order_by(IntelligenceSyncHistory.started_at.desc())
            .limit(1)
        )
        is_running = is_sync_running(db, provider_name)

        if provider_name == "nvd":
            record_count = db.scalar(select(func.count(CveIntelligence.id))) or 0
        elif provider_name == "kev":
            record_count = db.scalar(select(func.count(KevIntelligence.id))) or 0
        elif provider_name == "epss":
            record_count = db.scalar(select(func.count(EpssHistory.id))) or 0
        else:  # cwe
            record_count = db.scalar(select(func.count(CweCatalog.id))) or 0

        providers[provider_name] = {
            "record_count": record_count,
            "is_running": is_running,
            "last_success": (
                last_success.started_at.isoformat() if last_success else None
            ),
            "last_attempt": (
                last_attempt.started_at.isoformat() if last_attempt else None
            ),
            "last_attempt_status": last_attempt.status if last_attempt else None,
            "last_error": last_attempt.error_summary if last_attempt and last_attempt.status == "failed" else None,
        }

    return SyncStatusResponse(**providers)


# --- CVE Endpoints ----------------------------------------------------------


@router.get("/cves", response_model=PaginatedResponse[CveSearchResponse])
def search_cves(
    db: Session = Depends(get_db),
    q: Optional[str] = Query(None, max_length=255),
    vendor: Optional[str] = Query(None, max_length=255),
    product: Optional[str] = Query(None, max_length=255),
    severity: Optional[str] = Query(None, pattern="^(critical|high|medium|low|none)$"),
    is_kev: Optional[bool] = None,
    min_cvss: Optional[float] = Query(None, ge=0.0, le=10.0),
    max_cvss: Optional[float] = Query(None, ge=0.0, le=10.0),
    published_after: Optional[datetime] = None,
    published_before: Optional[datetime] = None,
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
):
    """Search CVEs with filters."""
    stmt = select(CveIntelligence)

    if q:
        stmt = stmt.where(
            (CveIntelligence.cve_id.ilike(f"%{q}%"))
            | (CveIntelligence.description.ilike(f"%{q}%"))
        )
    if vendor:
        stmt = stmt.where(CveIntelligence.vendors_json.ilike(f"%{vendor}%"))
    if product:
        stmt = stmt.where(CveIntelligence.products_json.ilike(f"%{product}%"))
    if severity:
        stmt = stmt.where(CveIntelligence.cvss_severity == severity)
    if min_cvss is not None:
        stmt = stmt.where(CveIntelligence.cvss_base_score >= min_cvss)
    if max_cvss is not None:
        stmt = stmt.where(CveIntelligence.cvss_base_score <= max_cvss)
    if published_after:
        stmt = stmt.where(CveIntelligence.published_date >= published_after)
    if published_before:
        stmt = stmt.where(CveIntelligence.published_date <= published_before)
    if is_kev is not None:
        kev_cves = select(KevIntelligence.cve_id).where(KevIntelligence.is_kev == is_kev)
        stmt = stmt.where(CveIntelligence.cve_id.in_(kev_cves))

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    stmt = stmt.order_by(CveIntelligence.published_date.desc().nullslast())
    stmt = stmt.offset((page - 1) * per_page).limit(per_page)
    rows = db.scalars(stmt).all()

    return PaginatedResponse(
        items=[CveSearchResponse.model_validate(r) for r in rows],
        meta=PaginationMeta(
            total=total, page=page, per_page=per_page,
            pages=(total + per_page - 1) // per_page,
        ),
    )


@router.get("/cves/{cve_id}", response_model=CveDetailResponse)
def get_cve_details(cve_id: str, db: Session = Depends(get_db)):
    """Get detailed CVE intelligence."""
    normalized = normalize_cve_id(cve_id)
    if not normalized:
        raise HTTPException(status_code=400, detail="Invalid CVE ID format")

    cve = db.scalar(
        select(CveIntelligence).where(CveIntelligence.cve_id == normalized)
    )
    if not cve:
        raise HTTPException(status_code=404, detail=f"CVE {normalized} not found in database")

    return CveDetailResponse.model_validate(cve)


# --- EPSS Endpoints ---------------------------------------------------------


@router.get("/epss/{cve_id}", response_model=EpssResponse)
def get_epss_score(cve_id: str, db: Session = Depends(get_db)):
    """Get latest EPSS score for a CVE."""
    normalized = normalize_cve_id(cve_id)
    if not normalized:
        raise HTTPException(status_code=400, detail="Invalid CVE ID format")

    epss = db.scalar(
        select(EpssHistory)
        .where(EpssHistory.cve_id == normalized)
        .order_by(EpssHistory.score_date.desc().nullslast())
        .limit(1)
    )
    if not epss:
        raise HTTPException(status_code=404, detail=f"EPSS score not available for {normalized}")

    return EpssResponse.model_validate(epss)


@router.get("/epss/{cve_id}/history", response_model=List[EpssResponse])
def get_epss_history(
    cve_id: str,
    db: Session = Depends(get_db),
    limit: int = Query(30, ge=1, le=365),
):
    """Get EPSS score history for a CVE."""
    normalized = normalize_cve_id(cve_id)
    if not normalized:
        raise HTTPException(status_code=400, detail="Invalid CVE ID format")

    return db.scalars(
        select(EpssHistory)
        .where(EpssHistory.cve_id == normalized)
        .order_by(EpssHistory.score_date.desc().nullslast())
        .limit(limit)
    ).all()


# --- KEV Endpoints ----------------------------------------------------------


@router.get("/kev", response_model=PaginatedResponse[KevResponse])
def list_kev(
    db: Session = Depends(get_db),
    vendor: Optional[str] = Query(None, max_length=255),
    product: Optional[str] = Query(None, max_length=255),
    ransomware: Optional[bool] = None,
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
):
    """List CISA Known Exploited Vulnerabilities."""
    stmt = select(KevIntelligence).where(KevIntelligence.is_kev == True)

    if vendor:
        stmt = stmt.where(KevIntelligence.vendor_project.ilike(f"%{vendor}%"))
    if product:
        stmt = stmt.where(KevIntelligence.product.ilike(f"%{product}%"))
    if ransomware is not None:
        stmt = stmt.where(KevIntelligence.ransomware_campaign == ransomware)

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    stmt = stmt.order_by(KevIntelligence.date_added.desc())
    stmt = stmt.offset((page - 1) * per_page).limit(per_page)
    rows = db.scalars(stmt).all()

    return PaginatedResponse(
        items=[KevResponse.model_validate(r) for r in rows],
        meta=PaginationMeta(
            total=total, page=page, per_page=per_page,
            pages=(total + per_page - 1) // per_page,
        ),
    )


@router.get("/kev/{cve_id}", response_model=KevResponse)
def get_kev_entry(cve_id: str, db: Session = Depends(get_db)):
    """Get KEV entry for a specific CVE."""
    normalized = normalize_cve_id(cve_id)
    if not normalized:
        raise HTTPException(status_code=400, detail="Invalid CVE ID format")

    kev = db.scalar(
        select(KevIntelligence).where(KevIntelligence.cve_id == normalized)
    )
    if not kev:
        raise HTTPException(status_code=404, detail=f"{normalized} not in KEV catalog")

    return KevResponse.model_validate(kev)


# --- Affected Products ------------------------------------------------------


@router.get("/products", response_model=PaginatedResponse[AffectedProductResponse])
def search_products(
    db: Session = Depends(get_db),
    vendor: Optional[str] = Query(None, max_length=255),
    product: Optional[str] = Query(None, max_length=255),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
):
    """Search affected products in knowledge base."""
    stmt = select(AffectedProduct)

    if vendor:
        stmt = stmt.where(AffectedProduct.vendor.ilike(f"%{vendor}%"))
    if product:
        stmt = stmt.where(AffectedProduct.product.ilike(f"%{product}%"))

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    stmt = stmt.order_by(AffectedProduct.cve_id)
    stmt = stmt.offset((page - 1) * per_page).limit(per_page)
    rows = db.scalars(stmt).all()

    return PaginatedResponse(
        items=[AffectedProductResponse.model_validate(r) for r in rows],
        meta=PaginationMeta(
            total=total, page=page, per_page=per_page,
            pages=(total + per_page - 1) // per_page,
        ),
    )


# --- CWE Catalog ------------------------------------------------------------


@router.get("/cwe", response_model=PaginatedResponse[CweCatalogResponse])
def list_cwe(
    db: Session = Depends(get_db),
    q: Optional[str] = Query(None, max_length=255),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
):
    """Search the authoritative CWE weakness catalog."""
    stmt = select(CweCatalog)
    if q:
        stmt = stmt.where(
            (CweCatalog.cwe_id.ilike(f"%{q}%"))
            | (CweCatalog.name.ilike(f"%{q}%"))
        )

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    # Numeric CWE ordering for stable, human-friendly results.
    stmt = stmt.order_by(CweCatalog.cwe_id).offset((page - 1) * per_page).limit(per_page)
    rows = db.scalars(stmt).all()

    return PaginatedResponse(
        items=[CweCatalogResponse.model_validate(r) for r in rows],
        meta=PaginationMeta(
            total=total, page=page, per_page=per_page,
            pages=(total + per_page - 1) // per_page,
        ),
    )


@router.get("/cwe/{cwe_id}", response_model=CweCatalogResponse)
def get_cwe(cwe_id: str, db: Session = Depends(get_db)):
    """Get a CWE weakness definition."""
    normalized = normalize_cwe_id(cwe_id)
    if not normalized:
        raise HTTPException(status_code=400, detail="Invalid CWE ID format")

    cwe = db.scalar(select(CweCatalog).where(CweCatalog.cwe_id == normalized))
    if not cwe:
        raise HTTPException(status_code=404, detail=f"CWE {normalized} not in catalog")

    return CweCatalogResponse.model_validate(cwe)


@router.post("/assess", response_model=AssessmentResponse)
def assess_product_version(
    request: AssessmentRequest,
    db: Session = Depends(get_db),
):
    """Assess whether a product/version is affected by known CVEs."""
    from app.services.version_matching import (
        DetectedProduct,
        matches_affected_product,
    )

    detected = DetectedProduct(
        vendor=request.vendor,
        product=request.product,
        version=request.version,
        cpe=request.cpe,
        detection_source="manual",
        confidence="high",
    )

    # Find affected products matching vendor/product
    stmt = select(AffectedProduct)
    if request.vendor:
        stmt = stmt.where(AffectedProduct.vendor.ilike(request.vendor))
    if request.product:
        stmt = stmt.where(AffectedProduct.product.ilike(request.product))
    if request.cpe:
        stmt = stmt.where(AffectedProduct.cpe_identifier.ilike(f"%{request.cpe}%"))

    affected_rows = db.scalars(stmt.limit(100)).all()

    if not affected_rows:
        return AssessmentResponse(
            status="unknown",
            confidence="low",
            evidence={"matched_products": 0},
            explanation="No matching product criteria found in knowledge base",
        )

    # Check against each affected product criterion
    best_result = None
    matched_count = 0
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
        ecosystem = ap.version_ecosystem or request.ecosystem
        assessment = matches_affected_product(detected, criteria, ecosystem=ecosystem)
        matched_count += 1

        # Track best (most severe) assessment
        status_rank = {
            "confirmed_affected": 4,
            "potentially_affected": 3,
            "needs_review": 2,
            "unknown": 1,
            "not_affected": 0,
        }
        if best_result is None or status_rank.get(assessment.status, 0) > status_rank.get(best_result.status, 0):
            best_result = assessment

    if best_result:
        return AssessmentResponse(
            status=best_result.status,
            confidence=best_result.confidence,
            evidence={**best_result.evidence, "matched_products": matched_count},
            explanation=best_result.explanation,
        )

    return AssessmentResponse(
        status="unknown",
        confidence="low",
        evidence={"matched_products": matched_count},
        explanation="Unable to assess with available intelligence",
    )


# --- Finding Enrichment -----------------------------------------------------


@router.post("/enrich", response_model=List[EnrichmentResponse])
def enrich_findings(
    request: EnrichRequest,
    db: Session = Depends(get_db),
):
    """Enrich findings with intelligence data (synchronous batch)."""
    enrichments = []
    for finding_id in request.finding_ids:
        finding = db.get(Finding, finding_id)
        if not finding:
            continue

        if not finding.cve_id:
            # Cannot enrich without CVE ID
            continue

        try:
            enrichment = enrich_finding(db, finding)
            if enrichment:
                enrichments.append(EnrichmentResponse.model_validate(enrichment))
        except Exception as exc:
            logger.warning(f"Failed to enrich finding {finding_id}: {exc}")
            continue

    return enrichments


@router.get("/enrichment/{finding_id}", response_model=EnrichmentResponse)
def get_finding_enrichment(finding_id: UUID, db: Session = Depends(get_db)):
    """Get enrichment for a specific finding."""
    enrichment = db.scalar(
        select(FindingEnrichment).where(FindingEnrichment.finding_id == finding_id)
    )
    if not enrichment:
        raise HTTPException(status_code=404, detail=f"No enrichment found for finding {finding_id}")

    return EnrichmentResponse.model_validate(enrichment)


# --- Correlation ------------------------------------------------------------


def _observation_from_finding(f) -> CorrelatedObservation:
    return CorrelatedObservation(
        finding_id=f.id,
        title=f.title,
        severity=f.severity,
        detection_source=f.detection_source,
        cve_id=f.cve_id,
        affected_asset=f.affected_asset,
        port=f.port,
        protocol=f.protocol,
        url=f.url,
        verification_status=f.verification_status,
    )


@router.get("/correlation", response_model=CorrelationResponse)
def get_correlation(
    cve_id: Optional[str] = Query(None, max_length=64),
    asset: Optional[str] = Query(None, max_length=1024),
    db: Session = Depends(get_db),
):
    """Return conservative correlation clusters of scanner observations.

    Clusters are formed ONLY when observations share a valid CVE and the same
    asset identity. The original scanner findings are preserved and returned so
    each contributing observation remains individually inspectable.
    """
    clusters = correlate_findings(db)

    filtered = []
    correlated_findings = 0
    for cluster in clusters:
        if cluster.cve_id is None:
            # Singletons without a CVE identity are not meaningful correlations.
            continue
        if cve_id and cluster.cve_id != normalize_cve_id(cve_id):
            continue
        if asset and (cluster.asset_identity or "") != asset.strip().lower():
            continue

        observations = [_observation_from_finding(m) for m in cluster.members]
        correlated_findings += len(observations)
        filtered.append(
            CorrelationClusterResponse(
                cluster_id=cluster.cluster_id,
                cve_id=cluster.cve_id,
                asset_identity=cluster.asset_identity,
                observation_count=len(observations),
                observations=observations,
            )
        )

    return CorrelationResponse(
        clusters=filtered,
        total_clusters=len(filtered),
        correlated_findings=correlated_findings,
    )


# --- Asynchronous batch enrichment ------------------------------------------


@router.post("/enrichment/jobs", response_model=EnrichmentJobResponse, status_code=202)
def create_enrichment_job(
    request: EnrichmentJobRequest,
    db: Session = Depends(get_db),
):
    """Dispatch an asynchronous batch enrichment job via Celery.

    Returns 202 with the job record; poll ``GET /enrichment/jobs/{id}`` for
    status and results. Existing scanner findings are never mutated.
    """
    # Only enqueue findings that exist; report unknown ids up front.
    existing_ids = []
    for fid in request.finding_ids:
        if db.get(Finding, fid) is not None:
            existing_ids.append(fid)

    job = FindingEnrichmentJob(
        status="pending",
        total_findings=len(existing_ids),
        requested_by="api",
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    from app.workers.celery_app import app as celery_app

    celery_app.send_task(
        "app.workers.intelligence_tasks.enrich_findings_batch_task",
        kwargs={
            "job_id": str(job.id),
            "finding_ids": [str(fid) for fid in existing_ids],
        },
        queue="intelligence",
    )

    return EnrichmentJobResponse.model_validate(job)


@router.get("/enrichment/jobs/{job_id}", response_model=EnrichmentJobResponse)
def get_enrichment_job(job_id: UUID, db: Session = Depends(get_db)):
    """Retrieve status and results for an asynchronous enrichment job."""
    job = db.get(FindingEnrichmentJob, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"Enrichment job {job_id} not found")

    return EnrichmentJobResponse.model_validate(job)


# --- Synchronization Management ---------------------------------------------


@router.post("/sync", response_model=SyncHistoryResponse)
def trigger_sync(
    request: SyncTriggerRequest,
    db: Session = Depends(get_db),
):
    """Manually trigger a provider synchronization (non-overlapping)."""
    # Reconcile orphaned 'running' records first so a crashed/timed-out sync
    # cannot permanently block the provider via the overlapping-sync guard.
    fail_stale_syncs(db, provider=request.provider)

    if is_sync_running(db, request.provider):
        raise HTTPException(
            status_code=409,
            detail=f"A {request.provider} sync is already running"
        )

    sync_record = start_sync(db, request.provider, request.sync_type)

    try:
        if request.provider == "nvd":
            provider = NvdProvider(api_key=settings.NVD_API_KEY or None)
            result = sync_nvd_cves(db, provider, incremental=(request.sync_type == "incremental"))
            sync_record = complete_sync(db, sync_record, result)
        elif request.provider == "kev":
            provider = KevProvider()
            result = sync_kev(db, provider)
            sync_record = complete_sync(db, sync_record, result)
        elif request.provider == "epss":
            provider = EpssProvider()
            result = sync_epss_for_cves(db, provider, limit=100)
            sync_record = complete_sync(db, sync_record, result)
        elif request.provider == "cwe":
            provider = CweProvider()
            result = sync_cwe_catalog(db, provider)
            sync_record = complete_sync(db, sync_record, result)
        else:
            raise HTTPException(status_code=400, detail=f"Unknown provider: {request.provider}")

        return SyncHistoryResponse.model_validate(sync_record)

    except Exception as exc:
        logger.exception(f"Sync failed for {request.provider}")
        sync_record = fail_sync(db, sync_record, str(exc))
        raise HTTPException(
            status_code=500,
            detail=f"Sync failed: {str(exc)[:500]}"
        )


@router.get("/sync/history", response_model=PaginatedResponse[SyncHistoryResponse])
def get_sync_history(
    db: Session = Depends(get_db),
    provider: Optional[str] = Query(None, pattern="^(nvd|kev|epss|cwe)$"),
    status: Optional[str] = Query(None, pattern="^(running|completed|failed|partial)$"),
    limit: int = Query(50, ge=1, le=200),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
):
    """Get synchronization history."""
    stmt = select(IntelligenceSyncHistory)

    if provider:
        stmt = stmt.where(IntelligenceSyncHistory.provider == provider)
    if status:
        stmt = stmt.where(IntelligenceSyncHistory.status == status)

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    stmt = stmt.order_by(IntelligenceSyncHistory.started_at.desc())
    stmt = stmt.offset((page - 1) * per_page).limit(limit)
    rows = db.scalars(stmt).all()

    return PaginatedResponse(
        items=[SyncHistoryResponse.model_validate(r) for r in rows],
        meta=PaginationMeta(
            total=total, page=page, per_page=per_page,
            pages=(total + per_page - 1) // per_page,
        ),
    )


@router.get("/sync/{sync_id}", response_model=SyncHistoryResponse)
def get_sync_details(sync_id: UUID, db: Session = Depends(get_db)):
    """Get details of a specific sync run."""
    sync_record = db.get(IntelligenceSyncHistory, sync_id)
    if not sync_record:
        raise HTTPException(status_code=404, detail=f"Sync {sync_id} not found")

    return SyncHistoryResponse.model_validate(sync_record)

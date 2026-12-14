"""Immutable report snapshot construction.

A snapshot is a bounded, serializable projection of the authoritative database
state at generation time. Once written and checksummed it is never mutated, so a
completed report never silently changes when its source findings are later
modified. The snapshot is NOT an alternative source of truth for vulnerability
records -- it is a point-in-time view used only for rendering.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.models.finding import Finding, FindingEvidence, Severity, VerificationStatus, VulnerabilityReference
from app.models.intelligence import FindingEnrichment
from app.models.scan import ScanJob

# Severity ordering for consistent, deterministic presentation.
SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFORMATIONAL,
]


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _clamp_text(value: Optional[str], limit: int) -> Optional[str]:
    """Truncate untrusted text to a bounded length (None preserved)."""
    if value is None:
        return None
    if len(value) <= limit:
        return value
    return value[:limit] + "…[truncated]"


@dataclass
class SnapshotFinding:
    """A single finding projected into the report snapshot."""

    id: str
    title: str
    severity: str
    detection_source: str
    verification_status: str
    cvss_score: Optional[float] = None
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    affected_asset: Optional[str] = None
    affected_service: Optional[str] = None
    port: Optional[int] = None
    protocol: Optional[str] = None
    url: Optional[str] = None
    parameter: Optional[str] = None
    description: Optional[str] = None
    evidence: Optional[str] = None
    reproduction: Optional[str] = None
    remediation: Optional[str] = None
    first_detected: Optional[str] = None
    last_detected: Optional[str] = None
    campaign_target_id: Optional[str] = None
    asset_id: Optional[str] = None
    scan_job_id: Optional[str] = None
    references: List[Dict[str, Optional[str]]] = field(default_factory=list)
    enrichment: Optional[Dict[str, Any]] = None


@dataclass
class SnapshotTarget:
    """A campaign target and its scan completion status."""

    id: str
    title: str
    target: str
    status: str
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    error_message: Optional[str] = None
    scanner_profiles: Optional[str] = None
    scan_statuses: List[str] = field(default_factory=list)
    finding_count: int = 0


@dataclass
class ReportSnapshot:
    """The complete, immutable data projection used to render a report."""

    generated_at: str
    report_type: str
    filters: Dict[str, Any]
    campaign: Optional[Dict[str, Any]]
    targets: List[SnapshotTarget]
    findings: List[SnapshotFinding]
    statistics: Dict[str, Any]
    max_findings: int
    truncated: bool = False


def _severity_counts(findings: List[SnapshotFinding]) -> Dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def _build_campaign_section(
    campaign: Optional[AssessmentCampaign],
    targets: List[SnapshotTarget],
) -> Optional[Dict[str, Any]]:
    if campaign is None:
        return None
    completed = sum(1 for t in targets if t.status == "completed")
    failed = sum(1 for t in targets if t.status == "failed")
    skipped = sum(1 for t in targets if t.status in {"cancelled"})
    incomplete = sum(1 for t in targets if t.status in {"pending", "queued", "running"})
    return {
        "id": str(campaign.id),
        "name": campaign.name,
        "description": campaign.description,
        "assessment_type": campaign.assessment_type,
        "status": campaign.status,
        "created_at": _iso(campaign.created_at),
        "started_at": _iso(campaign.started_at),
        "completed_at": _iso(campaign.completed_at),
        "target_total": len(targets),
        "target_completed": completed,
        "target_failed": failed,
        "target_skipped": skipped,
        "target_incomplete": incomplete,
        "scan_successfully": completed,
    }


def build_snapshot(
    db: Session,
    *,
    report_type: str,
    campaign_id: Optional[UUID],
    filters: Dict[str, Any],
    report_scope: Optional[str] = None,
    assessment_target_id: Optional[UUID] = None,
) -> ReportSnapshot:
    """Collect a bounded, consistent snapshot of campaign + finding state.

    Reads run inside the caller's transaction. Findings are fetched in a single
    bounded query (no N+1): references and enrichment are loaded in bulk for
    just the selected finding ids. Source findings are NEVER mutated.
    """

    max_findings = settings.REPORT_MAX_FINDINGS
    text_limit = settings.REPORT_MAX_FINDING_TEXT_CHARS

    # Scope resolution. ``individual_assessment`` is keyed by the assessment
    # target (``campaign_targets`` row) — the same row the individual-assessment
    # detail endpoint uses. The lookup is independent of any synthetic container
    # campaign name so assessments remain isolated even when several live under
    # the same ad-hoc container.
    scope = report_scope or ("campaign" if campaign_id is not None else "findings_export")
    assessment_target: Optional[CampaignTarget] = None
    if scope == "individual_assessment":
        if assessment_target_id is None:
            raise ValueError("individual assessment scope requires assessment_target_id")
        assessment_target = db.get(CampaignTarget, assessment_target_id)
        if assessment_target is None:
            raise ValueError("Individual assessment not found")
        if campaign_id is not None and campaign_id != assessment_target.campaign_id:
            raise ValueError("Individual assessment does not belong to the specified campaign")
    elif assessment_target_id is not None:
        raise ValueError("assessment_target_id requires individual_assessment scope")

    campaign: Optional[AssessmentCampaign] = None
    if campaign_id is not None:
        campaign = db.get(AssessmentCampaign, campaign_id)
    elif assessment_target is not None:
        # Display-only context: the container campaign the assessment lives in.
        # It is never used to select findings for an individual assessment.
        campaign = db.get(AssessmentCampaign, assessment_target.campaign_id)

    # --- Targets + scan statuses (bounded by campaign membership) -----------
    target_rows: List[CampaignTarget] = []
    if assessment_target is not None:
        target_rows = [assessment_target]
    elif campaign is not None:
        target_rows = list(
            db.scalars(
                select(CampaignTarget)
                .where(CampaignTarget.campaign_id == campaign.id)
                .order_by(CampaignTarget.position, CampaignTarget.created_at)
            )
        )

    target_ids = [t.id for t in target_rows]

    # Bulk scan-job statuses per target.
    scan_status_by_target: Dict[UUID, List[str]] = {tid: [] for tid in target_ids}
    if target_ids:
        job_rows = db.execute(
            select(ScanJob.campaign_target_id, ScanJob.status).where(
                ScanJob.campaign_target_id.in_(target_ids)
            )
        ).all()
        for target_id, status in job_rows:
            scan_status_by_target.setdefault(target_id, []).append(status)

    # --- Findings (filtered, bounded) --------------------------------------
    stmt = select(Finding).order_by(Finding.created_at.desc())
    if assessment_target is not None:
        # Authoritative isolation: the validated assessment target id alone
        # decides which findings belong to this report. A client-supplied
        # campaign_target_id filter or the synthetic container campaign can
        # never widen it.
        stmt = stmt.where(Finding.campaign_target_id == assessment_target.id)
    elif campaign_id is not None:
        stmt = stmt.where(Finding.campaign_id == campaign_id)
    severity_filter = filters.get("severity")
    if severity_filter:
        # Both a single legacy string and a list of selected severities are
        # valid; an empty or invalid selection is rejected earlier by the API
        # layer so it can never silently widen the report.
        severities = [severity_filter] if isinstance(severity_filter, str) else list(severity_filter or [])
        severities = [s for s in severities if s in SEVERITY_ORDER]
        if severities:
            stmt = stmt.where(Finding.severity.in_(severities))
    if filters.get("detection_source"):
        stmt = stmt.where(Finding.detection_source == filters["detection_source"])
    if filters.get("verification_status"):
        stmt = stmt.where(Finding.verification_status == filters["verification_status"])
    if filters.get("campaign_target_id") and assessment_target is None:
        stmt = stmt.where(Finding.campaign_target_id == filters["campaign_target_id"])
    if filters.get("asset_id"):
        stmt = stmt.where(Finding.asset_id == filters["asset_id"])
    # Bounded retrieval: never load unlimited findings into memory.
    finding_rows = list(db.scalars(stmt.limit(max_findings + 1)))
    truncated = len(finding_rows) > max_findings
    finding_rows = finding_rows[:max_findings]

    finding_ids = [f.id for f in finding_rows]

    # Bulk-load references and enrichment to avoid N+1.
    refs_by_finding: Dict[UUID, List[Dict[str, Optional[str]]]] = {}
    if finding_ids:
        ref_rows = db.scalars(
            select(VulnerabilityReference).where(VulnerabilityReference.finding_id.in_(finding_ids))
        ).all()
        for ref in ref_rows:
            refs_by_finding.setdefault(ref.finding_id, []).append(
                {
                    "source": ref.source,
                    "url": ref.url,
                    "reference_id": ref.reference_id,
                    "description": _clamp_text(ref.description, text_limit),
                }
            )

    enrich_by_finding: Dict[UUID, Dict[str, Any]] = {}
    if finding_ids:
        enrich_rows = db.scalars(
            select(FindingEnrichment).where(FindingEnrichment.finding_id.in_(finding_ids))
        ).all()
        for e in enrich_rows:
            enrich_by_finding[e.finding_id] = {
                "cve_id": e.cve_id,
                "cvss_score": e.cvss_score,
                "cvss_severity": e.cvss_severity,
                "cvss_vector": e.cvss_vector,
                "epss_probability": e.epss_probability,
                "kev_status": e.kev_status,
                "assessment_status": e.assessment_status,
                "confidence_level": e.confidence_level,
                "remediation_summary": _clamp_text(e.remediation_summary, text_limit),
                "enrichment_timestamp": _iso(e.enrichment_timestamp),
            }

    # Optional evidence inclusion (raw scanner artifacts excluded by default).
    include_evidence = bool(filters.get("include_evidence"))
    evidence_by_finding: Dict[UUID, List[str]] = {}
    if include_evidence and finding_ids:
        ev_rows = db.scalars(
            select(FindingEvidence).where(FindingEvidence.finding_id.in_(finding_ids))
        ).all()
        for ev in ev_rows:
            # Only bounded textual evidence; never file paths / raw artifacts.
            if ev.content:
                evidence_by_finding.setdefault(ev.finding_id, []).append(
                    _clamp_text(ev.content, text_limit)
                )

    snapshot_findings: List[SnapshotFinding] = []
    for f in finding_rows:
        ev_text = None
        if include_evidence:
            parts = evidence_by_finding.get(f.id, [])
            ev_text = "\n---\n".join(parts) if parts else None
        snapshot_findings.append(
            SnapshotFinding(
                id=str(f.id),
                title=f.title,
                severity=f.severity,
                detection_source=f.detection_source,
                verification_status=f.verification_status,
                cvss_score=f.cvss_score,
                cve_id=f.cve_id,
                cwe_id=f.cwe_id,
                affected_asset=f.affected_asset,
                affected_service=f.affected_service,
                port=f.port,
                protocol=f.protocol,
                url=f.url,
                parameter=f.parameter,
                description=_clamp_text(f.description, text_limit),
                evidence=ev_text,
                reproduction=_clamp_text(f.reproduction, text_limit),
                remediation=_clamp_text(f.remediation, text_limit),
                first_detected=_iso(f.first_detected),
                last_detected=_iso(f.last_detected),
                campaign_target_id=str(f.campaign_target_id) if f.campaign_target_id else None,
                asset_id=str(f.asset_id) if f.asset_id else None,
                scan_job_id=str(f.scan_job_id) if f.scan_job_id else None,
                references=refs_by_finding.get(f.id, []),
                enrichment=enrich_by_finding.get(f.id),
            )
        )

    # Findings per target for the target inventory section.
    findings_per_target: Dict[Optional[str], int] = {}
    for sf in snapshot_findings:
        key = sf.campaign_target_id
        findings_per_target[key] = findings_per_target.get(key, 0) + 1

    snapshot_targets: List[SnapshotTarget] = []
    for t in target_rows:
        snapshot_targets.append(
            SnapshotTarget(
                id=str(t.id),
                title=t.title,
                target=t.target,
                status=t.status,
                started_at=_iso(t.started_at),
                completed_at=_iso(t.completed_at),
                error_message=t.error_message,
                scanner_profiles=t.scanner_profiles,
                scan_statuses=scan_status_by_target.get(t.id, []),
                finding_count=findings_per_target.get(str(t.id), 0),
            )
        )

    severity_counts = _severity_counts(snapshot_findings)
    total = len(snapshot_findings)
    # Exclude false positives / accepted risk from the actionable denominator.
    actionable = [
        sf for sf in snapshot_findings
        if sf.verification_status not in {
            VerificationStatus.FALSE_POSITIVE,
            VerificationStatus.ACCEPTED_RISK,
        }
    ]
    by_source: Dict[str, int] = {}
    by_asset: Dict[str, int] = {}
    for sf in snapshot_findings:
        by_source[sf.detection_source] = by_source.get(sf.detection_source, 0) + 1
        if sf.affected_asset:
            by_asset[sf.affected_asset] = by_asset.get(sf.affected_asset, 0) + 1

    statistics = {
        "total_findings": total,
        "unique_findings": total,  # each normalized row is already de-duplicated upstream
        "actionable_findings": len(actionable),
        "severity_counts": severity_counts,
        "by_detection_source": dict(sorted(by_source.items())),
        "by_asset": dict(sorted(by_asset.items(), key=lambda kv: (-kv[1], kv[0]))),
        "truncated": truncated,
        "max_findings": max_findings,
    }

    return ReportSnapshot(
        generated_at=_utcnow_iso(),
        report_type=report_type,
        filters=dict(filters),
        campaign=_build_campaign_section(campaign, snapshot_targets),
        targets=snapshot_targets,
        findings=snapshot_findings,
        statistics=statistics,
        max_findings=max_findings,
        truncated=truncated,
    )


def snapshot_to_dict(snapshot: ReportSnapshot) -> Dict[str, Any]:
    """Serialize a snapshot to a JSON-safe dict."""

    data = asdict(snapshot)
    return data


def snapshot_to_json(snapshot: ReportSnapshot) -> str:
    return json.dumps(snapshot_to_dict(snapshot), ensure_ascii=False, default=str)
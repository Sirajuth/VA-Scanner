"""Reporting API endpoints (Phase 9).

Business logic lives in the reporting service; route handlers only validate
input, authorize according to the existing access model and serialize responses.
Snapshot and artifact filesystem paths are never returned. Downloads are
streamed through a controlled endpoint with explicit content types.
"""

from __future__ import annotations

import logging
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.db.session import get_db
from app.models.report import (
    Report,
    ReportArtifact,
    ReportFormat,
    ReportStatus,
    ReportType,
)
from app.schemas.report import (
    FormatInfo,
    FormatsResponse,
    PreviewFinding,
    ReportCreateRequest,
    ReportDashboardResponse,
    ReportListResponse,
    ReportListMeta,
    ReportPreviewResponse,
    ReportResponse,
    SnapshotMetaResponse,
    TemplateInfo,
    TemplatesResponse,
)
from app.services.reporting import service, storage
from app.api.auth_deps import Principal, require_operator

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/reports", tags=["reports"])


def _get_report_or_404(db: Session, report_id: UUID) -> Report:
    report = db.get(Report, report_id)
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    return report


# Mutations (job creation, cancellation, retry) change queued/completed work,
# so they require ``operator`` at minimum; reads stay at ``viewer`` (Phase 10).
_REPORT_MUTATING_METHODS = {"POST"}


def _artifact_response(artifact: ReportArtifact):
    from app.schemas.report import ReportArtifactResponse
    return ReportArtifactResponse(
        format=artifact.format,
        file_name=artifact.file_name,
        content_type=artifact.content_type,
        size_bytes=artifact.size_bytes,
        checksum=artifact.checksum,
    )


def _report_response(db: Session, report: Report) -> ReportResponse:
    formats = service.requested_formats(report)
    artifacts = list(report.artifacts) if report.status == ReportStatus.COMPLETED else []
    return ReportResponse(
        id=report.id,
        campaign_id=report.campaign_id,
        name=report.name,
        report_type=report.report_type,
        version=report.version,
        format=report.format,
        formats=formats,
        status=report.status,
        filters=service._parse_json(report.filters_json, {}),
        snapshot_meta=service._parse_json(report.snapshot_meta_json, None),
        summary=service._parse_json(report.summary_json, None),
        started_at=report.started_at,
        completed_at=report.completed_at,
        cancel_requested=report.cancel_requested,
        retry_count=report.retry_count,
        expires_at=report.expires_at,
        error_message=report.error_message,
        artifacts=[_artifact_response(a) for a in artifacts],
        created_at=report.created_at,
)


@router.post("", response_model=ReportResponse, status_code=status.HTTP_202_ACCEPTED)
def create_report(
    payload: ReportCreateRequest,
    principal: Principal = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Create a report generation job (queued) and dispatch it asynchronously."""

    try:
        report = service.create_report(
            db,
            campaign_id=payload.campaign_id,
            report_type=payload.report_type,
            formats=payload.formats,
            filters=payload.filters,
            requested_by="api",
            title=payload.title,
            report_scope=payload.report_scope,
            assessment_target_id=payload.assessment_target_id,
        )
    except service.ReportError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except service.SnapshotTooLargeError as exc:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail=str(exc))

    from app.workers.celery_app import app as celery_app

    try:
        celery_app.send_task(
            "app.workers.report_tasks.generate_report_task",
            kwargs={"report_id": str(report.id)},
            queue="reports",
        )
    except Exception:  # noqa: BLE001 — broker unavailable; job stays queued for recovery
        logger.warning("Failed to dispatch report %s to broker; left queued", report.id)

    return _report_response(db, report)


@router.get("/formats", response_model=FormatsResponse)
def list_formats():
    """List supported output formats."""

    from app.services.reporting.export_tabular import CONTENT_TYPES
    descriptions = {
        ReportFormat.PDF: "Professional paginated PDF report with cover, TOC, charts and findings.",
        ReportFormat.DOCX: "Editable Microsoft Word document with headings and tables.",
        ReportFormat.CSV: "UTF-8 CSV, one row per finding (formula-injection safe).",
        ReportFormat.XLSX: "Excel workbook with summary, severity and findings worksheets.",
    }
    return FormatsResponse(
        formats=[
            FormatInfo(
                format=fmt,
                content_type=CONTENT_TYPES.get(fmt, "application/octet-stream"),
                description=descriptions.get(fmt, ""),
            )
            for fmt in ReportFormat.ALL
        ]
    )


@router.get("/templates", response_model=TemplatesResponse)
def list_templates():
    """List available report templates (static, non-executable)."""

    return TemplatesResponse(
        templates=[
            TemplateInfo(
                type=ReportType.CAMPAIGN_ASSESSMENT,
                label="Campaign Assessment Report",
                description="Full assessment: scope, targets, findings, remediation, references, limitations.",
            ),
            TemplateInfo(
                type=ReportType.TECHNICAL,
                label="Technical Vulnerability Report",
                description="Detailed per-finding technical detail with evidence and references.",
            ),
            TemplateInfo(
                type=ReportType.EXECUTIVE,
                label="Executive Summary Report",
                description="Concise management summary with risk observations and priorities.",
            ),
            TemplateInfo(
                type=ReportType.FINDINGS_EXPORT,
                label="Finding Export",
                description="Filtered finding export (CSV/XLSX) independent of a full report.",
            ),
        ]
    )


@router.get("/dashboard", response_model=ReportDashboardResponse)
def report_dashboard(db: Session = Depends(get_db)):
    """Report counts by status for the reporting dashboard."""

    rows = db.execute(
        select(Report.status, func.count(Report.id)).group_by(Report.status)
    ).all()
    counts = {s: 0 for s in ReportStatus.ALL}
    for status_value, count in rows:
        counts[status_value] = count
    return ReportDashboardResponse(
        total=sum(counts.values()),
        queued=counts[ReportStatus.QUEUED],
        processing=counts[ReportStatus.PROCESSING],
        completed=counts[ReportStatus.COMPLETED],
        failed=counts[ReportStatus.FAILED],
        cancelled=counts[ReportStatus.CANCELLED],
    )


@router.get("", response_model=ReportListResponse)
def list_reports(
    db: Session = Depends(get_db),
    campaign_id: Optional[UUID] = Query(None),
    report_type: Optional[str] = Query(None, max_length=64),
    status_filter: Optional[str] = Query(None, alias="status", max_length=32),
    page: int = Query(1, ge=1),
    per_page: int = Query(25, ge=1, le=100),
):
    """List reports with pagination and filters."""

    conditions = []
    if campaign_id is not None:
        conditions.append(Report.campaign_id == campaign_id)
    if report_type:
        conditions.append(Report.report_type == report_type)
    if status_filter:
        conditions.append(Report.status == status_filter)

    base = select(Report)
    if conditions:
        base = base.where(*conditions)
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    offset = (page - 1) * per_page
    rows = list(
        db.scalars(
            base.order_by(Report.created_at.desc()).offset(offset).limit(per_page)
        )
    )
    pages = (total + per_page - 1) // per_page if total else 0
    return ReportListResponse(
        items=[_report_response(db, r) for r in rows],
        meta=ReportListMeta(total=total, page=page, per_page=per_page, pages=pages),
    )

    report = service.get_report(db, report_id)
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    return report


@router.get("/{report_id}", response_model=ReportResponse)
def get_report(report_id: UUID, db: Session = Depends(get_db)):
    """Return report metadata and status."""

    report = _get_report_or_404(db, report_id)
    return _report_response(db, report)


@router.post("/{report_id}/cancel", response_model=ReportResponse)
def cancel_report(
    report_id: UUID,
    principal: Principal = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Cancel a report if cancellation is still possible."""

    report = _get_report_or_404(db, report_id)
    try:
        report = service.request_cancel(db, report)
    except service.ReportError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    return _report_response(db, report)


@router.post("/{report_id}/retry", response_model=ReportResponse)
def retry_report(
    report_id: UUID,
    principal: Principal = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Requeue an eligible failed/cancelled report."""

    report = _get_report_or_404(db, report_id)
    try:
        report = service.retry_report(db, report)
    except service.ReportError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    from app.workers.celery_app import app as celery_app

    try:
        celery_app.send_task(
            "app.workers.report_tasks.generate_report_task",
            kwargs={"report_id": str(report.id)},
            queue="reports",
        )
    except Exception:  # noqa: BLE001
        logger.warning("Failed to dispatch retry for report %s; left queued", report.id)
    return _report_response(db, report)


@router.get("/{report_id}/preview", response_model=ReportPreviewResponse)
def report_preview(report_id: UUID, db: Session = Depends(get_db)):
    """Return a bounded read-only preview from the stored snapshot."""

    report = _get_report_or_404(db, report_id)
    if not storage.file_exists(report.snapshot_path):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Report snapshot unavailable")
    raw = storage.read_bytes(report.snapshot_path, limit=settings.REPORT_MAX_SNAPSHOT_BYTES)
    from app.services.reporting.render import _deserialize_snapshot

    snapshot = _deserialize_snapshot(raw.decode("utf-8"))
    limit = settings.REPORT_PREVIEW_FINDINGS
    findings = [
        PreviewFinding(
            id=UUID(f.id),
            title=f.title,
            severity=f.severity,
            detection_source=f.detection_source,
            verification_status=f.verification_status,
            cvss_score=f.cvss_score,
            cve_id=f.cve_id,
            affected_asset=f.affected_asset,
            port=f.port,
        )
        for f in snapshot.findings[:limit]
    ]
    return ReportPreviewResponse(
        report_id=report.id,
        generated_at=snapshot.generated_at,
        report_type=snapshot.report_type,
        campaign=snapshot.campaign,
        statistics=snapshot.statistics,
        severity_counts=snapshot.statistics.get("severity_counts", {}),
        targets=[
            {"id": t.id, "title": t.title, "target": t.target, "status": t.status, "finding_count": t.finding_count}
            for t in snapshot.targets
        ],
        findings=findings,
        findings_total=len(snapshot.findings),
        truncated=snapshot.truncated or len(snapshot.findings) > limit,
    )


@router.get("/{report_id}/snapshot", response_model=SnapshotMetaResponse)
def report_snapshot_meta(report_id: UUID, db: Session = Depends(get_db)):
    """Return safe snapshot metadata (never raw unrestricted internal data)."""

    report = _get_report_or_404(db, report_id)
    meta = service._parse_json(report.snapshot_meta_json, {})
    return SnapshotMetaResponse(
        report_id=report.id,
        generated_at=meta.get("generated_at"),
        checksum=report.snapshot_checksum,
        size_bytes=meta.get("size_bytes"),
        finding_count=meta.get("finding_count"),
        target_count=meta.get("target_count"),
        truncated=meta.get("truncated"),
        filters=service._parse_json(report.filters_json, {}),
    )


@router.get("/{report_id}/download/{fmt}")
def download_report(report_id: UUID, fmt: str, db: Session = Depends(get_db)):
    """Stream a completed report artifact with proper content type/disposition."""

    fmt = fmt.lower()
    if fmt not in ReportFormat.ALL:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Unsupported format: {fmt}")
    try:
        artifact = service.authorize_download(db, report_id, fmt)
    except service.ReportError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    try:
        data = storage.read_bytes(artifact.file_path)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Artifact unavailable")

    return Response(
        content=data,
        media_type=artifact.content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{artifact.file_name}"',
            "X-Artifact-Sha256": artifact.checksum or "",
            "X-Artifact-Size": str(artifact.size_bytes or 0),
        },
    )
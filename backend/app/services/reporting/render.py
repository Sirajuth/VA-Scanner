"""Renderer orchestration: load the immutable snapshot and render all formats.

PDF, DOCX, CSV and XLSX are generated from the SAME validated snapshot so every
output is internally consistent.
"""

from __future__ import annotations

import json
import logging
from typing import List
from uuid import UUID

from sqlalchemy.orm import Session

from app.config import settings
from app.models.report import Report, ReportFormat
from app.services.reporting import service, storage
from app.services.reporting.export_tabular import render_csv, render_xlsx
from app.services.reporting.render_docx import render_docx
from app.services.reporting.render_pdf import render_pdf
from app.services.reporting.snapshot import (
    ReportSnapshot,
    SnapshotFinding,
    SnapshotTarget,
)

logger = logging.getLogger(__name__)


def _deserialize_snapshot(raw: str) -> ReportSnapshot:
    """Reconstruct a ReportSnapshot from stored JSON (read-only)."""

    data = json.loads(raw)
    findings = [
        SnapshotFinding(
            id=f["id"],
            title=f["title"],
            severity=f["severity"],
            detection_source=f["detection_source"],
            verification_status=f["verification_status"],
            cvss_score=f.get("cvss_score"),
            cve_id=f.get("cve_id"),
            cwe_id=f.get("cwe_id"),
            affected_asset=f.get("affected_asset"),
            affected_service=f.get("affected_service"),
            port=f.get("port"),
            protocol=f.get("protocol"),
            url=f.get("url"),
            parameter=f.get("parameter"),
            description=f.get("description"),
            evidence=f.get("evidence"),
            reproduction=f.get("reproduction"),
            remediation=f.get("remediation"),
            first_detected=f.get("first_detected"),
            last_detected=f.get("last_detected"),
            campaign_target_id=f.get("campaign_target_id"),
            asset_id=f.get("asset_id"),
            scan_job_id=f.get("scan_job_id"),
            references=f.get("references") or [],
            enrichment=f.get("enrichment"),
        )
        for f in data.get("findings", [])
    ]
    targets = [
        SnapshotTarget(
            id=t["id"],
            title=t["title"],
            target=t["target"],
            status=t["status"],
            started_at=t.get("started_at"),
            completed_at=t.get("completed_at"),
            error_message=t.get("error_message"),
            scanner_profiles=t.get("scanner_profiles"),
            scan_statuses=t.get("scan_statuses") or [],
            finding_count=t.get("finding_count", 0),
        )
        for t in data.get("targets", [])
    ]
    return ReportSnapshot(
        generated_at=data["generated_at"],
        report_type=data["report_type"],
        filters=data.get("filters") or {},
        campaign=data.get("campaign"),
        targets=targets,
        findings=findings,
        statistics=data["statistics"],
        max_findings=data.get("max_findings", settings.REPORT_MAX_FINDINGS),
        truncated=data.get("truncated", False),
    )


def _file_stem(report: Report) -> str:
    """Generate a safe, internal artifact filename stem for a report."""

    # Internal generated names only — never user-supplied filesystem paths.
    return f"report-{report.id}"


def _render_one(snapshot: ReportSnapshot, report: Report, fmt: str) -> bytes:
    title = report.name
    if fmt == ReportFormat.PDF:
        return render_pdf(snapshot, title=title)
    if fmt == ReportFormat.DOCX:
        return render_docx(snapshot, title=title)
    if fmt == ReportFormat.CSV:
        return render_csv(snapshot)
    if fmt == ReportFormat.XLSX:
        return render_xlsx(snapshot)
    raise service.ReportError(f"Unsupported report format: {fmt}")


def generate_report(db: Session, report_id: UUID) -> Report:
    """Render all requested formats for a report from its stored snapshot.

    Called by the Celery task. Honors cancellation between formats and enforces
    the per-artifact size ceiling. Idempotent: re-running replaces artifacts.
    """

    report = service.get_report(db, report_id)
    if report is None:
        raise service.ReportError("Report not found")

    if report.cancel_requested:
        return service.mark_cancelled(db, report)
    if report.status == service.ReportStatus.COMPLETED:
        return report

    service.mark_processing(db, report, celery_task_id=report.celery_task_id)

    if not storage.file_exists(report.snapshot_path):
        return service.mark_failed(db, report, "Report snapshot is missing")

    try:
        raw = storage.read_bytes(report.snapshot_path)
        snapshot = _deserialize_snapshot(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        logger.exception("Failed to load snapshot for report %s", report_id)
        return service.mark_failed(db, report, f"Snapshot load failed: {exc}")

    stem = _file_stem(report)
    for fmt in service.requested_formats(report):
        db.refresh(report)
        if report.cancel_requested:
            return service.mark_cancelled(db, report)
        try:
            data = _render_one(snapshot, report, fmt)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Render failed for report %s format %s", report_id, fmt)
            return service.mark_failed(db, report, f"Rendering {fmt} failed: {exc}")
        if len(data) > settings.REPORT_MAX_ARTIFACT_BYTES:
            return service.mark_failed(
                db, report, f"Generated {fmt} artifact exceeds the size limit"
            )
        service.replace_artifact(
            db, report, fmt=fmt, file_name=f"{stem}.{fmt}", data=data
        )

    db.refresh(report)
    if report.cancel_requested:
        return service.mark_cancelled(db, report)
    return service.mark_completed(db, report)
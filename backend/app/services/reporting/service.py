"""Report creation, versioning, lifecycle and download authorization.

Business logic lives here (not in route handlers). Version numbers are allocated
per (campaign, report_type) under a PostgreSQL advisory lock so concurrent
creation cannot produce duplicate versions. Completed reports use an immutable
snapshot; a newly generated report reflects updated source data and receives a
new version.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.config import settings
from app.models.campaign import AssessmentCampaign
from app.models.report import (
    CANCELLABLE_STATUSES,
    RETRYABLE_STATUSES,
    Report,
    ReportArtifact,
    ReportFormat,
    ReportStatus,
    ReportType,
)
from app.services.reporting import storage
from app.services.reporting.export_tabular import CONTENT_TYPES
from app.services.reporting.snapshot import build_snapshot, snapshot_to_json

logger = logging.getLogger(__name__)

PRIMARY_FORMAT_ORDER = [ReportFormat.PDF, ReportFormat.DOCX, ReportFormat.XLSX, ReportFormat.CSV]

# Advisory-lock key space for report version allocation (arbitrary constant).
_VERSION_LOCK_BASE = 0x5245_504F  # 'REPO'


class ReportError(ValueError):
    """Raised for invalid report operations."""


class SnapshotTooLargeError(ReportError):
    """Raised when the snapshot exceeds the configured size ceiling."""


def _validate_formats(formats: List[str]) -> List[str]:
    cleaned: List[str] = []
    for fmt in formats:
        if fmt not in ReportFormat.ALL:
            raise ReportError(f"Unsupported report format: {fmt}")
        if fmt not in cleaned:
            cleaned.append(fmt)
    if not cleaned:
        raise ReportError("At least one output format is required")
    # Deterministic primary-format ordering.
    cleaned.sort(key=lambda f: PRIMARY_FORMAT_ORDER.index(f))
    return cleaned


def _validate_type(report_type: str) -> str:
    if report_type not in ReportType.ALL:
        raise ReportError(f"Unsupported report type: {report_type}")
    return report_type


def _normalize_filters(filters: Dict[str, Any]) -> Dict[str, Any]:
    """Whitelist and normalize report filters (never raw SQL fragments)."""

    allowed_keys = {
        "severity",
        "detection_source",
        "verification_status",
        "campaign_target_id",
        "asset_id",
        "include_evidence",
        "include_remediation",
    }
    normalized: Dict[str, Any] = {}
    for key, value in (filters or {}).items():
        if key not in allowed_keys or value in (None, "", []):
            continue
        normalized[key] = value
    return normalized


def get_next_version(db: Session, campaign_id: Optional[UUID], report_type: str) -> int:
    """Allocate the next version for (campaign, report_type) under a lock.

    Uses a transaction-level advisory lock so concurrent creations serialize.
    The lock is released automatically at the end of the caller's transaction.
    """

    lock_key = _VERSION_LOCK_BASE ^ (hash(str(campaign_id)) & 0xFFFF) ^ (hash(report_type) & 0xFFFF)
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": lock_key})
    if campaign_id is None:
        current = db.scalar(
            select(func.max(Report.version)).where(
                Report.campaign_id.is_(None), Report.report_type == report_type
            )
        )
    else:
        current = db.scalar(
            select(func.max(Report.version)).where(
                Report.campaign_id == campaign_id, Report.report_type == report_type
            )
        )
    return (current or 0) + 1


def create_report(
    db: Session,
    *,
    campaign_id: Optional[UUID],
    report_type: str,
    formats: List[str],
    filters: Optional[Dict[str, Any]] = None,
    requested_by: Optional[str] = None,
    generated_by: Optional[UUID] = None,
    title: Optional[str] = None,
) -> Report:
    """Validate inputs, build an immutable snapshot and create a queued report.

    The snapshot is written to private storage and checksummed. The report row is
    created in ``queued`` state and dispatched to the ``reports`` Celery queue by
    the caller (API or task) after commit.
    """

    report_type = _validate_type(report_type)
    ordered_formats = _validate_formats(formats)
    normalized_filters = _normalize_filters(filters)

    if campaign_id is not None:
        campaign = db.get(AssessmentCampaign, campaign_id)
        if campaign is None:
            raise ReportError("Campaign not found")

    version = get_next_version(db, campaign_id, report_type)

    # Build the immutable snapshot from the current authoritative state.
    snapshot = build_snapshot(
        db,
        report_type=report_type,
        campaign_id=campaign_id,
        filters=normalized_filters,
    )
    snapshot_json = snapshot_to_json(snapshot)
    if len(snapshot_json.encode("utf-8")) > settings.REPORT_MAX_SNAPSHOT_BYTES:
        raise SnapshotTooLargeError("Report snapshot exceeds the configured size limit")

    if title:
        name = title.strip()[:255]
    else:
        base = campaign.name if campaign_id and (campaign := db.get(AssessmentCampaign, campaign_id)) else "Findings"
        name = f"{base} — {report_type.replace('_', ' ').title()} v{version}"[:255]

    report = Report(
        campaign_id=campaign_id,
        name=name,
        report_type=report_type,
        version=version,
        format=ordered_formats[0],  # primary format
        formats_json=json.dumps(ordered_formats),
        filters_json=json.dumps(normalized_filters),
        status=ReportStatus.QUEUED,
        requested_by=requested_by,
        generated_by=generated_by,
        summary_json=json.dumps(snapshot.statistics),
    )
    db.add(report)
    db.flush()  # assign id for snapshot storage

    # Persist the immutable snapshot.
    path = storage.snapshot_path(report.id)
    size, checksum = storage.write_bytes(path, snapshot_json.encode("utf-8"))
    report.snapshot_path = str(path)
    report.snapshot_checksum = checksum
    report.snapshot_meta_json = json.dumps(
        {
            "generated_at": snapshot.generated_at,
            "size_bytes": size,
            "finding_count": len(snapshot.findings),
            "target_count": len(snapshot.targets),
            "truncated": snapshot.truncated,
            "checksum": checksum,
        }
    )
    db.commit()
    db.refresh(report)
    return report


def get_report(db: Session, report_id: UUID) -> Optional[Report]:
    return db.get(Report, report_id)


def _parse_json(value: Optional[str], default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return default


def requested_formats(report: Report) -> List[str]:
    formats = _parse_json(report.formats_json, [])
    if formats:
        return formats
    return [report.format] if report.format else []


def mark_processing(db: Session, report: Report, *, celery_task_id: Optional[str] = None) -> Report:
    if report.status in {ReportStatus.COMPLETED}:
        return report
    report.status = ReportStatus.PROCESSING
    report.started_at = report.started_at or datetime.now(timezone.utc)
    if celery_task_id:
        report.celery_task_id = celery_task_id
    db.commit()
    db.refresh(report)
    return report


def mark_completed(db: Session, report: Report) -> Report:
    report.status = ReportStatus.COMPLETED
    report.completed_at = datetime.now(timezone.utc)
    report.error_message = None
    db.commit()
    db.refresh(report)
    return report


def mark_failed(db: Session, report: Report, error: str) -> Report:
    report.status = ReportStatus.FAILED
    report.completed_at = datetime.now(timezone.utc)
    report.error_message = str(error)[:2000]
    db.commit()
    db.refresh(report)
    return report


def request_cancel(db: Session, report: Report) -> Report:
    """Request cancellation if the report is still cancellable."""

    if report.status not in CANCELLABLE_STATUSES:
        raise ReportError(f"Report cannot be cancelled in status '{report.status}'")
    report.cancel_requested = True
    # A queued report that has not started is cancelled immediately.
    if report.status == ReportStatus.QUEUED:
        report.status = ReportStatus.CANCELLED
        report.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(report)
    return report


def mark_cancelled(db: Session, report: Report) -> Report:
    report.status = ReportStatus.CANCELLED
    report.completed_at = report.completed_at or datetime.now(timezone.utc)
    db.commit()
    db.refresh(report)
    return report


def retry_report(db: Session, report: Report) -> Report:
    """Requeue an eligible failed/cancelled report.

    Regenerates from the existing immutable snapshot (idempotent artifact
    handling: existing artifacts are replaced on completion). Bounded retries.
    """

    if report.status not in RETRYABLE_STATUSES:
        raise ReportError(f"Report cannot be retried in status '{report.status}'")
    if report.retry_count >= settings.REPORT_MAX_RETRIES:
        raise ReportError("Report retry limit reached")
    if not storage.file_exists(report.snapshot_path):
        raise ReportError("Report snapshot is missing; regenerate a new report instead")
    report.status = ReportStatus.QUEUED
    report.cancel_requested = False
    report.error_message = None
    report.completed_at = None
    report.started_at = None
    report.retry_count += 1
    report.celery_task_id = None
    db.commit()
    db.refresh(report)
    return report


def replace_artifact(
    db: Session,
    report: Report,
    *,
    fmt: str,
    file_name: str,
    data: bytes,
) -> ReportArtifact:
    """Store (or replace) an artifact for a report, recording size + checksum."""

    path = storage.artifact_path(report.id, fmt, file_name)
    size, checksum = storage.write_bytes(path, data)
    content_type = CONTENT_TYPES.get(fmt, "application/octet-stream")

    # Idempotent: remove any prior artifact for this format.
    existing = db.scalars(
        select(ReportArtifact).where(
            ReportArtifact.report_id == report.id, ReportArtifact.format == fmt
        )
    ).all()
    for old in existing:
        db.delete(old)
    db.flush()

    artifact = ReportArtifact(
        report_id=report.id,
        format=fmt,
        file_name=safe_basename(file_name),
        file_path=str(path),
        content_type=content_type,
        size_bytes=size,
        checksum=checksum,
    )
    db.add(artifact)
    # Mirror onto the legacy primary-format columns for backward compatibility.
    if report.format == fmt:
        report.file_path = str(path)
        report.checksum = checksum
    db.commit()
    db.refresh(artifact)
    return artifact


def safe_basename(name: str) -> str:
    """Return only the filename component (defense against path traversal)."""

    from pathlib import Path

    return Path(name).name


def get_artifact(db: Session, report_id: UUID, fmt: str) -> Optional[ReportArtifact]:
    return db.scalar(
        select(ReportArtifact).where(
            ReportArtifact.report_id == report_id, ReportArtifact.format == fmt
        )
    )


def authorize_download(db: Session, report_id: UUID, fmt: str) -> ReportArtifact:
    """Authorize and return a completed report's artifact for download.

    Raises ReportError if the report/artifact is unavailable or not completed.
    Never exposes internal filesystem paths to the caller.
    """

    report = get_report(db, report_id)
    if report is None:
        raise ReportError("Report not found")
    if report.status != ReportStatus.COMPLETED:
        raise ReportError("Report is not completed")
    artifact = get_artifact(db, report_id, fmt)
    if artifact is None or not storage.file_exists(artifact.file_path):
        raise ReportError("Requested report format is not available")
    return artifact


def recover_stale_processing(db: Session, *, stale_after_seconds: int = 1800) -> int:
    """Mark reports stuck in ``processing`` as failed (worker interruption)."""

    cutoff = datetime.fromtimestamp(
        datetime.now(timezone.utc).timestamp() - stale_after_seconds, tz=timezone.utc
    )
    stale = list(
        db.scalars(
            select(Report).where(
                Report.status == ReportStatus.PROCESSING,
                Report.updated_at < cutoff,
            )
        )
    )
    for report in stale:
        report.status = ReportStatus.FAILED
        report.error_message = "Report generation interrupted; marked failed for retry"
        report.completed_at = datetime.now(timezone.utc)
    if stale:
        db.commit()
    return len(stale)
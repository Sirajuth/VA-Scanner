"""Per-scan detection associations for deduplicated findings.

Findings are deduplicated across scans (one row per underlying issue), but
every scan that detects an issue must remain attributable. This module
records a :class:`FindingDetection` row per (finding, scan job) pair, so:

* a later scan that re-detects an existing finding is linked to it,
* the latest assessment can list the findings *it* detected,
* the finding's own ``first_detected`` / ``last_detected`` keep the global
  first-seen / last-seen values,
* individual and campaign reports stay isolated because association is always
  scoped to the scan job (and hence the campaign target / campaign).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.finding import Finding, FindingDetection


def record_detection(
    db: Session,
    *,
    finding: Finding,
    scan_job_id: uuid.UUID,
    campaign_target_id: Optional[uuid.UUID],
    detection_source: str,
    scanner_finding_id: Optional[str] = None,
    detected_at: Optional[datetime] = None,
) -> FindingDetection:
    """Create (or refresh) the detection association for one scan.

    Idempotent: the same scan detecting the same finding twice (a retry, or a
    duplicate alert) updates the existing row instead of inserting a second.
    """

    row = db.scalar(
        select(FindingDetection).where(
            FindingDetection.finding_id == finding.id,
            FindingDetection.scan_job_id == scan_job_id,
        )
    )
    if row is not None:
        row.detected_at = detected_at or row.detected_at
        row.scanner_finding_id = scanner_finding_id or row.scanner_finding_id
        db.flush()
        return row

    row = FindingDetection(
        finding_id=finding.id,
        scan_job_id=scan_job_id,
        campaign_target_id=campaign_target_id,
        detection_source=detection_source,
        scanner_finding_id=scanner_finding_id,
        detected_at=detected_at,
    )
    db.add(row)
    db.flush()
    return row


def finding_ids_for_jobs(db: Session, scan_job_ids) -> list[uuid.UUID]:
    """Return the distinct finding IDs detected by any of ``scan_job_ids``.

    Includes findings first created by one of the jobs (their ``scan_job_id``)
    and findings re-detected by one of the jobs (their detection rows), so a
    deduplicated finding is never lost from a later assessment.
    """

    ids = [jid for jid in scan_job_ids if jid is not None]
    if not ids:
        return []
    found: set[uuid.UUID] = set()
    for (finding_id,) in db.execute(
        select(FindingDetection.finding_id).where(
            FindingDetection.scan_job_id.in_(ids)
        )
    ):
        found.add(finding_id)
    for (finding_id,) in db.execute(
        select(Finding.id).where(Finding.scan_job_id.in_(ids))
    ):
        found.add(finding_id)
    return sorted(found, key=str)

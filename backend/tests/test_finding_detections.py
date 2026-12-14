"""Per-scan detection associations for deduplicated findings.

A finding is deduplicated globally, but every scan that detects it must remain
attributable -- otherwise a later assessment that re-detects an old issue looks
empty. These tests exercise the real upsert paths of all three scanners.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.models.finding import Finding, FindingDetection
from app.models.scan import ScanJob, ScanJobStatus
from app.services.finding_detections import finding_ids_for_jobs
from app.services.nuclei_service import upsert_nuclei_finding
from app.services.zap_service import upsert_zap_finding


def _target_with_jobs(db_session, scanners, target_value="web.example.test"):
    campaign = AssessmentCampaign(
        name=f"det-{uuid.uuid4().hex[:8]}", assessment_type="combined", status="draft"
    )
    db_session.add(campaign)
    db_session.flush()
    target = CampaignTarget(
        campaign_id=campaign.id, title="t", target=target_value, position=0
    )
    db_session.add(target)
    db_session.flush()
    jobs = []
    for scanner in scanners:
        job = ScanJob(
            campaign_target_id=target.id,
            scanner_type=scanner,
            status=ScanJobStatus.COMPLETED,
            authorization_acknowledged=True,
        )
        db_session.add(job)
        db_session.flush()
        jobs.append(job)
    return campaign, target, jobs


def _nuclei_data(key="nuclei:template-x"):
    return {"key": key, "title": "Nuclei issue", "severity": "medium", "evidence": "matched"}


# --- nuclei ---------------------------------------------------------------


def test_second_scan_associates_existing_finding(db_session):
    campaign, _target, (job1, job2) = _target_with_jobs(db_session, ["nuclei", "nuclei"])

    assert upsert_nuclei_finding(
        db_session, job1, _nuclei_data(), campaign_id=campaign.id, asset_id=None
    ) == "created"
    assert upsert_nuclei_finding(
        db_session, job2, _nuclei_data(), campaign_id=campaign.id, asset_id=None
    ) == "updated"

    finding = db_session.scalar(
        select(Finding).where(Finding.scanner_finding_id == "nuclei:template-x")
    )
    # Still one deduplicated finding row.
    assert len(db_session.scalars(select(Finding)).all()) == 1
    # ...but both scans are associated with it.
    detections = db_session.scalars(
        select(FindingDetection).where(FindingDetection.finding_id == finding.id)
    ).all()
    assert {d.scan_job_id for d in detections} == {job1.id, job2.id}
    # The finding itself keeps the original scan and the global first-seen.
    assert finding.scan_job_id == job1.id
    assert finding.first_detected is not None


def test_retry_same_scan_does_not_duplicate_detection(db_session):
    campaign, _target, (job1,) = _target_with_jobs(db_session, ["nuclei"])
    upsert_nuclei_finding(
        db_session, job1, _nuclei_data(), campaign_id=campaign.id, asset_id=None
    )
    upsert_nuclei_finding(
        db_session, job1, _nuclei_data(), campaign_id=campaign.id, asset_id=None
    )
    detections = db_session.scalars(select(FindingDetection)).all()
    assert len(detections) == 1


def test_finding_ids_for_jobs_includes_redetected(db_session):
    campaign, _target, (job1, job2) = _target_with_jobs(db_session, ["nuclei", "nuclei"])
    upsert_nuclei_finding(
        db_session, job1, _nuclei_data(), campaign_id=campaign.id, asset_id=None
    )
    upsert_nuclei_finding(
        db_session, job2, _nuclei_data(), campaign_id=campaign.id, asset_id=None
    )
    finding = db_session.scalar(select(Finding))

    # The later job re-detected the finding even though scan_job_id == job1.
    assert finding_ids_for_jobs(db_session, [job2.id]) == [finding.id]
    assert finding_ids_for_jobs(db_session, [job1.id]) == [finding.id]


# --- zap ------------------------------------------------------------------


def test_zap_second_scan_associates_existing_finding(db_session):
    campaign, _target, (job1, job2) = _target_with_jobs(
        db_session, ["zap", "zap"], target_value="https://app.example.test"
    )
    data = {
        "key": "zap:10038:https://app.example.test/:GET:",
        "title": "ZAP issue",
        "severity": "medium",
        "evidence": "ev",
        "url": "https://app.example.test/",
    }
    assert upsert_zap_finding(
        db_session, job1, data, campaign_id=campaign.id, asset_id=None
    ) == "created"
    assert upsert_zap_finding(
        db_session, job2, data, campaign_id=campaign.id, asset_id=None
    ) == "updated"

    finding = db_session.scalar(select(Finding).where(Finding.detection_source == "zap"))
    job_ids = {
        d.scan_job_id
        for d in db_session.scalars(
            select(FindingDetection).where(FindingDetection.finding_id == finding.id)
        )
    }
    assert job_ids == {job1.id, job2.id}


# --- isolation ------------------------------------------------------------


def test_detections_are_isolated_per_target(db_session):
    campaign_a, target_a, (job_a,) = _target_with_jobs(db_session, ["nuclei"])
    campaign_b, target_b, (job_b,) = _target_with_jobs(db_session, ["nuclei"])
    # Same stable key on two different targets -> two separate findings.
    upsert_nuclei_finding(
        db_session, job_a, _nuclei_data(), campaign_id=campaign_a.id, asset_id=None
    )
    upsert_nuclei_finding(
        db_session, job_b, _nuclei_data(), campaign_id=campaign_b.id, asset_id=None
    )
    findings = db_session.scalars(select(Finding)).all()
    assert len(findings) == 2
    assert {f.campaign_target_id for f in findings} == {target_a.id, target_b.id}
    ids_a = finding_ids_for_jobs(db_session, [job_a.id])
    assert len(ids_a) == 1

"""UAT Round 2 remediation regression tests.

Covers: fixed scanner classification (issue 5), quoted bulk target parsing
(issue 2), individual manual targets + listing (issues 3/4), and safe deletes
with child scan jobs (issue 8).
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.campaign_targets import parse_bulk_targets, _split_name_target
from app.db.session import get_db
from app.main import app as fastapi_app
from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.models.finding import Finding
from app.models.scan import ScanJob, ScanJobStatus
from app.services.scan_orchestration import classify_assessment_target


@pytest.fixture
def client(db_session):
    def _override():
        yield db_session

    fastapi_app.dependency_overrides[get_db] = _override
    try:
        with TestClient(fastapi_app) as c:
            yield c
    finally:
        fastapi_app.dependency_overrides.pop(get_db, None)


# --- Issue 2: quoted bulk target parsing ------------------------------------


def test_split_quoted_pair():
    assert _split_name_target('"PROD-WEB01":"https://example.com"') == (
        "PROD-WEB01",
        "https://example.com",
    )


def test_split_quoted_ip():
    assert _split_name_target('"TESTDEV01":"10.2.1.15"') == ("TESTDEV01", "10.2.1.15")


def test_split_bare_url_rejected_without_name():
    """Bulk input must be ``"NAME":"TARGET"``. A bare URL has no name and is rejected."""
    import pytest

    with pytest.raises(ValueError):
        _split_name_target("https://example.com")


def test_parse_bulk_per_line_errors_and_duplicates():
    result = parse_bulk_targets(
        "combined",
        '"TESTDEV01":"10.2.1.15"\n"PROD-WEB01":"https://example.com"\n\nbad target!!\n"DUPE":"10.2.1.15"',
    )
    assert len(result.parsed) == 2
    assert {p.name for p in result.parsed} == {"TESTDEV01", "PROD-WEB01"}
    lines = {e.line for e in result.errors}
    assert 4 in lines and 5 in lines
    assert not result.valid


def test_parse_bulk_preserves_names():
    result = parse_bulk_targets("combined", '"API-PRODUCTION":"api.example.com"')
    assert result.valid and result.parsed[0].name == "API-PRODUCTION"
    assert result.parsed[0].target == "api.example.com"


def test_bulk_validate_by_type_endpoint(client):
    r = client.post(
        "/api/v1/campaigns/targets/validate",
        json={"assessment_type": "combined", "input": '"N":"10.2.1.15"'},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["valid"] and body["parsed"][0]["name"] == "N"


# --- Issue 3: individual manual target -------------------------------------


def test_individual_manual_target_host(client, db_session):
    r = client.post(
        "/api/v1/scans/assess",
        json={
            "target": "10.2.3.4",
            "name": "MANUAL-HOST",
            "profile": "quick",
            "authorization_acknowledged": True,
        },
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["target_type"] == "host_network"
    assert set(body["scanners_selected"]) == {"nmap", "nuclei"}


def test_individual_manual_target_web(client, db_session):
    r = client.post(
        "/api/v1/scans/assess",
        json={
            "target": "manual.example.test",
            "name": "MANUAL-WEB",
            "profile": "quick",
            "authorization_acknowledged": True,
        },
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["target_type"] == "web_application"
    assert set(body["scanners_selected"]) == {"nuclei", "zap"}


# --- Issue 4: individual list endpoint -------------------------------------


def test_individual_list_includes_manual_assessment(client, db_session):
    client.post(
        "/api/v1/scans/assess",
        json={
            "target": "10.9.8.7",
            "name": "LISTED-HOST",
            "profile": "quick",
            "authorization_acknowledged": True,
        },
    )
    r = client.get("/api/v1/scans/individual")
    assert r.status_code == 200, r.text
    rows = r.json()
    row = next(row for row in rows if row["target"] == "10.9.8.7")
    assert row["target_type"] == "host_network"
    assert row["scanners"]
    assert "progress_percent" in row


# --- Issue 5: classification matrix ----------------------------------------


@pytest.mark.parametrize(
    "target,expected_type,expected_scanners",
    [
        ("192.0.2.10", "host_network", {"nmap", "nuclei"}),
        ("10.0.0.0/24", "host_network", {"nmap", "nuclei"}),
        ("app.example.test", "web_application", {"nuclei", "zap"}),
        ("http://app.example.test", "web_application", {"nuclei", "zap"}),
        ("https://app.example.test", "web_application", {"nuclei", "zap"}),
    ],
)
def test_classification_matrix(target, expected_type, expected_scanners):
    from app.services.scan_orchestration import determine_applicable_scanners

    ttype, _norm, ok, _err = classify_assessment_target(target)
    assert ok and ttype == expected_type
    applicable = {r.scanner_type for r in determine_applicable_scanners(target) if r.applicable}
    assert applicable == expected_scanners


# --- Issue 8: delete with child jobs ---------------------------------------


def _seed_campaign_with_jobs(db_session, status="cancelled"):
    campaign = AssessmentCampaign(
        name=f"del-{uuid.uuid4().hex[:8]}", assessment_type="combined", status=status
    )
    db_session.add(campaign)
    db_session.flush()
    target = CampaignTarget(
        campaign_id=campaign.id, title="t", target="10.2.1.99", position=0
    )
    db_session.add(target)
    db_session.flush()
    job = ScanJob(
        campaign_target_id=target.id,
        scanner_type="nmap",
        status=ScanJobStatus.CANCELLED,
    )
    db_session.add(job)
    db_session.commit()
    return campaign, target, job


def test_delete_campaign_with_child_jobs_succeeds(client, db_session):
    campaign, target, job = _seed_campaign_with_jobs(db_session)
    cid, tid, jid = campaign.id, target.id, job.id
    r = client.delete(f"/api/v1/campaigns/{cid}")
    assert r.status_code == 204, r.text
    assert db_session.get(AssessmentCampaign, cid) is None
    assert db_session.get(CampaignTarget, tid) is None
    assert db_session.get(ScanJob, jid) is None


def test_remove_campaign_target_with_jobs_keeps_findings(client, db_session):
    campaign, target, job = _seed_campaign_with_jobs(db_session)
    finding = Finding(
        campaign_id=campaign.id,
        campaign_target_id=target.id,
        scan_job_id=job.id,
        title="historical finding",
        severity="high",
        detection_source="nmap",
        verification_status="unverified",
    )
    db_session.add(finding)
    db_session.commit()
    fid = finding.id
    r = client.delete(f"/api/v1/campaigns/{campaign.id}/targets/{target.id}")
    assert r.status_code == 204, r.text
    assert db_session.get(CampaignTarget, target.id) is None
    preserved = db_session.get(Finding, fid)
    assert preserved is not None
    assert preserved.scan_job_id is None


def test_delete_queued_scan_job_succeeds(client, db_session):
    campaign, target, job = _seed_campaign_with_jobs(db_session)
    job.status = ScanJobStatus.QUEUED
    db_session.commit()
    r = client.delete(f"/api/v1/scans/{job.id}")
    assert r.status_code == 200, r.text
    assert db_session.get(ScanJob, job.id) is None


def test_delete_completed_scan_job_rejected(client, db_session):
    campaign, target, job = _seed_campaign_with_jobs(db_session)
    job.status = ScanJobStatus.COMPLETED
    db_session.commit()
    r = client.delete(f"/api/v1/scans/{job.id}")
    assert r.status_code == 409


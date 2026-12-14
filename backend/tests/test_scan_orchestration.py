"""Tests for scanner applicability and unified scan orchestration (Batch 1).

Focus: the *applicability* decision (which scanners apply to a target type),
the campaign-wide "run campaign" fan-out, and the individual combined
assessment that aggregates jobs under one logical assessment. Scanner binaries
are never executed here; jobs are created but left in the outbox.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from app.db.session import get_db
from app.main import app as fastapi_app
from app.models.campaign import AssessmentCampaign
from app.models.scan import ScanJob, ScanJobStatus
from app.services import scan_orchestration as orch
from app.services.scan_orchestration import determine_applicable_scanners


def _override_db(db_session):
    def _gen():
        yield db_session

    return _gen


@pytest.fixture
def client(db_session):
    fastapi_app.dependency_overrides[get_db] = _override_db(db_session)
    try:
        with TestClient(fastapi_app) as c:
            yield c
    finally:
        fastapi_app.dependency_overrides.pop(get_db, None)


def _make_campaign(db_session, name, assessment_type="combined", targets=()):
    campaign = AssessmentCampaign(
        name=name, assessment_type=assessment_type, status="draft"
    )
    db_session.add(campaign)
    db_session.flush()
    from app.models.campaign import CampaignTarget

    for idx, value in enumerate(targets):
        db_session.add(
            CampaignTarget(
                campaign_id=campaign.id,
                title=value,
                target=value,
                position=idx,
            )
        )
    db_session.commit()
    db_session.refresh(campaign)
    return campaign


# ---------------------------------------------------------------------------
# Applicability decision — fixed scanner matrix (DNS-independent)
# ---------------------------------------------------------------------------


def _applicable(target):
    return {r.scanner_type: r.applicable for r in determine_applicable_scanners(target)}


def test_ipv4_is_host_network_nmap_nuclei():
    r = _applicable("192.0.2.10")
    assert r["nmap"] and r["nuclei"] and not r["zap"]


def test_ipv6_is_host_network_nmap_nuclei():
    r = _applicable("2001:db8::1")
    assert r["nmap"] and r["nuclei"] and not r["zap"]


def test_cidr_is_host_network_nmap_nuclei():
    r = _applicable("10.0.0.0/24")
    assert r["nmap"] and r["nuclei"] and not r["zap"]


def test_bare_domain_is_web_application_nuclei_zap():
    # Regression: a bare domain previously ran Nmap+Nuclei. It must be
    # Web Application -> Nuclei + ZAP, with NO Nmap.
    r = _applicable("app.example.test")
    assert r["nuclei"] and r["zap"] and not r["nmap"]


def test_http_url_is_web_application_nuclei_zap():
    r = _applicable("http://app.example.test")
    assert r["nuclei"] and r["zap"] and not r["nmap"]


def test_https_url_is_web_application_nuclei_zap():
    r = _applicable("https://app.example.test")
    assert r["nuclei"] and r["zap"] and not r["nmap"]


# An explicit http(s):// scheme MUST classify as a Web Application even when
# the host component is an IPv4 address. A bare IPv4 remains Host/Network.
def test_http_url_with_ipv4_is_web_application():
    r = _applicable("http://192.0.2.10")
    assert r["nuclei"] and r["zap"] and not r["nmap"]


def test_https_url_with_ipv4_is_web_application():
    r = _applicable("https://192.0.2.10")
    assert r["nuclei"] and r["zap"] and not r["nmap"]


def test_bare_ipv4_remains_host_network_despite_url_forms():
    # The scheme-less IPv4 never becomes a web target, and the two explicit
    # scheme forms of the SAME address stay distinct from the bare IP.
    from app.services.scan_orchestration import classify_assessment_target

    assert classify_assessment_target("192.0.2.10")[0] == "host_network"
    assert classify_assessment_target("http://192.0.2.10")[0] == "web_application"
    assert classify_assessment_target("https://192.0.2.10")[0] == "web_application"


def test_explicit_scheme_is_preserved_not_upgraded():
    # The original scheme must survive normalisation (no http->https upgrade).
    from app.services.scan_orchestration import classify_assessment_target

    assert classify_assessment_target("http://192.0.2.10")[1] == "http://192.0.2.10"
    assert classify_assessment_target("https://192.0.2.10")[1] == "https://192.0.2.10"


def test_dns_resolution_does_not_change_web_classification():
    # A domain that resolves to an IP is still a web application. Classification
    # is based on the original target text, never on resolution.
    from app.services.scan_orchestration import classify_assessment_target

    ttype, _norm, ok, _err = classify_assessment_target("app.example.test")
    assert ok
    assert ttype == "web_application"


def test_classification_normalises_bare_domain_to_https():
    from app.services.scan_orchestration import classify_assessment_target

    ttype, normalized, ok, _err = classify_assessment_target("app.example.test")
    assert ok and ttype == "web_application"
    assert normalized == "https://app.example.test"


def test_out_of_scope_target_applies_nothing():
    results = determine_applicable_scanners("10.0.0.0/8 is huge")
    assert all(not r.applicable for r in results)


def test_plan_for_host_target_lists_two_scanners(db_session):
    campaign = _make_campaign(db_session, f"c-{uuid.uuid4().hex[:8]}", targets=("192.0.2.10",))
    plan = orch.build_target_plan(campaign.targets[0])
    assert plan.target_type == "host_network"
    assert set(plan.scanners) == {"nmap", "nuclei"}


def test_plan_for_web_target_lists_two_scanners(db_session):
    campaign = _make_campaign(
        db_session, f"c-{uuid.uuid4().hex[:8]}", targets=("https://app.example.test",)
    )
    plan = orch.build_target_plan(campaign.targets[0])
    assert plan.target_type == "web_application"
    assert set(plan.scanners) == {"nuclei", "zap"}


def test_adhoc_campaign_names_are_hidden():
    from app.models.campaign import AssessmentCampaign

    assert orch.campaign_display_name(None) is None
    adhoc = AssessmentCampaign(name="Ad-hoc Nmap Scans")
    assert orch.campaign_display_name(adhoc) is None
    real = AssessmentCampaign(name="External Infrastructure Assessment")
    assert orch.campaign_display_name(real) == "External Infrastructure Assessment"


# ---------------------------------------------------------------------------
# Campaign-wide run
# ---------------------------------------------------------------------------


def test_run_campaign_combined_fans_out_per_target(client, db_session):
    campaign = _make_campaign(
        db_session,
        f"c-{uuid.uuid4().hex[:8]}",
        targets=("192.0.2.10", "https://app.example.test"),
    )
    r = client.post(
        f"/api/v1/scans/campaigns/{campaign.id}/start",
        json={"scanner_type": "combined", "profile": "quick", "authorization_acknowledged": True},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mode"] == "combined"
    # host -> nmap+nuclei (2), web -> nuclei+zap (2) = 4 jobs
    assert body["jobs_created"] == 4

    jobs = list(
        db_session.scalars(
            __import__("sqlalchemy").select(ScanJob).where(
                ScanJob.campaign_target_id.in_([t.id for t in campaign.targets])
            )
        )
    )
    assert len(jobs) == 4
    # All jobs stay in the outbox (pending_dispatch), not dispatched.
    assert all(j.dispatch_state == "pending_dispatch" for j in jobs)


def test_run_campaign_requires_authorization(client, db_session):
    campaign = _make_campaign(db_session, f"c-{uuid.uuid4().hex[:8]}", targets=("192.0.2.10",))
    r = client.post(
        f"/api/v1/scans/campaigns/{campaign.id}/start",
        json={"scanner_type": "combined", "profile": "quick"},
    )
    assert r.status_code == 422


def test_run_campaign_empty_rejected(client, db_session):
    campaign = _make_campaign(db_session, f"c-{uuid.uuid4().hex[:8]}")
    r = client.post(
        f"/api/v1/scans/campaigns/{campaign.id}/start",
        json={"scanner_type": "combined", "profile": "quick", "authorization_acknowledged": True},
    )
    assert r.status_code == 422


def test_campaign_progress_detail_breakdown(client, db_session):
    campaign = _make_campaign(
        db_session,
        f"c-{uuid.uuid4().hex[:8]}",
        targets=("192.0.2.10", "https://app.example.test"),
    )
    client.post(
        f"/api/v1/scans/campaigns/{campaign.id}/start",
        json={"scanner_type": "combined", "profile": "quick", "authorization_acknowledged": True},
    )
    r = client.get(f"/api/v1/scans/campaigns/{campaign.id}/detail")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total_targets"] == 2
    assert body["total_jobs"] == 4
    assert len(body["targets"]) == 2
    # Both host and web targets now run 2 scanners each.
    counts = sorted(t["total_jobs"] for t in body["targets"])
    assert counts == [2, 2]
    # Each job carries a user-facing display name (campaign based).
    for target in body["targets"]:
        for job in target["jobs"]:
            assert job["display_name"]
            assert campaign.name in job["display_name"]


# ---------------------------------------------------------------------------
# Individual combined assessment
# ---------------------------------------------------------------------------


def test_individual_assessment_aggregates_jobs(client, db_session):
    campaign = _make_campaign(
        db_session, f"c-{uuid.uuid4().hex[:8]}", targets=("192.0.2.10",)
    )
    target_id = campaign.targets[0].id
    r = client.post(
        "/api/v1/scans/assess",
        json={
            "campaign_target_id": str(target_id),
            "profile": "quick",
            "authorization_acknowledged": True,
        },
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["scanners_selected"] == ["nmap", "nuclei"]
    # ZAP does not apply to a bare host target; it is reported as skipped.
    assert [s["scanner_type"] for s in body["scanners_skipped"]] == ["zap"]
    assert len(body["jobs"]) == 2
    assert len(body["job_ids"]) == 2
    # Jobs were handed to the dispatcher immediately.
    assert all(job["status"] in {"pending", "queued"} for job in body["jobs"])


def test_individual_assessment_requires_target(client, db_session):
    r = client.post(
        "/api/v1/scans/assess",
        json={"profile": "quick", "authorization_acknowledged": True},
    )
    assert r.status_code == 422


def test_individual_assessment_requires_authorization(client, db_session):
    campaign = _make_campaign(db_session, f"c-{uuid.uuid4().hex[:8]}", targets=("192.0.2.10",))
    r = client.post(
        "/api/v1/scans/assess",
        json={
            "campaign_target_id": str(campaign.targets[0].id),
            "profile": "quick",
            "authorization_acknowledged": False,
        },
    )
    assert r.status_code == 422


def test_individual_assessment_by_asset(client, db_session):
    from app.models.asset import Asset

    asset = Asset(name="host-1", asset_type="host", identifier="192.0.2.55")
    db_session.add(asset)
    db_session.commit()
    db_session.refresh(asset)

    r = client.post(
        "/api/v1/scans/assess",
        json={
            "asset_id": str(asset.id),
            "profile": "quick",
            "authorization_acknowledged": True,
        },
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["scanners_selected"] == ["nmap", "nuclei"]


# ---------------------------------------------------------------------------
# Job display naming
# ---------------------------------------------------------------------------


def test_job_display_name_uses_campaign(client, db_session):
    campaign = _make_campaign(
        db_session, "External Infrastructure Assessment", targets=("192.0.2.10",)
    )
    client.post(
        f"/api/v1/scans/campaigns/{campaign.id}/start",
        json={"scanner_type": "combined", "profile": "quick", "authorization_acknowledged": True},
    )
    jobs = list(db_session.scalars(__import__("sqlalchemy").select(ScanJob)))
    assert jobs
    for job in jobs:
        meta = orch.describe_scan_job(db_session, job)
        assert meta["display_name"].startswith("External Infrastructure Assessment")
        assert str(job.id) not in meta["display_name"]
        assert "—" in meta["display_name"]


def test_listed_jobs_expose_display_name(client, db_session):
    campaign = _make_campaign(
        db_session, f"c-{uuid.uuid4().hex[:8]}", targets=("192.0.2.10",)
    )
    client.post(
        f"/api/v1/scans/campaigns/{campaign.id}/start",
        json={"scanner_type": "combined", "profile": "quick", "authorization_acknowledged": True},
    )
    r = client.get("/api/v1/scans", params={"campaign_id": str(campaign.id)})
    assert r.status_code == 200
    jobs = r.json()
    assert jobs
    assert all(j.get("display_name") for j in jobs)
    assert all("—" in (j.get("display_name") or "") for j in jobs)


# ---------------------------------------------------------------------------
# Campaign target management: add by value, validation, duplicates
# ---------------------------------------------------------------------------


def test_add_target_by_value_validates_assessment_type(client, db_session):
    campaign = _make_campaign(db_session, f"c-{uuid.uuid4().hex[:8]}", "host_network")
    # A web URL is not valid for a host_network campaign.
    r = client.post(
        f"/api/v1/campaigns/{campaign.id}/targets",
        json={"targets": ["https://app.example.test"]},
    )
    assert r.status_code == 422


def test_add_target_by_value_accepts_host_for_host_network(client, db_session):
    campaign = _make_campaign(db_session, f"c-{uuid.uuid4().hex[:8]}", "host_network")
    r = client.post(
        f"/api/v1/campaigns/{campaign.id}/targets",
        json={"targets": ["192.0.2.77"]},
    )
    assert r.status_code == 201, r.text


def test_add_target_duplicate_rejected(client, db_session):
    campaign = _make_campaign(db_session, f"c-{uuid.uuid4().hex[:8]}", "combined", targets=("192.0.2.10",))
    r = client.post(
        f"/api/v1/campaigns/{campaign.id}/targets",
        json={"targets": ["192.0.2.10"]},
    )
    assert r.status_code == 409


def test_add_target_requires_value_or_asset(client, db_session):
    campaign = _make_campaign(db_session, f"c-{uuid.uuid4().hex[:8]}", "combined")
    r = client.post(
        f"/api/v1/campaigns/{campaign.id}/targets",
        json={},
    )
    assert r.status_code == 422
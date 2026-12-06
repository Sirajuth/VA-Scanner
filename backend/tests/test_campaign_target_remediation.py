"""Regression tests for campaign inline-target defects D1 and D2.

D1: ``combined`` / ``host_network`` campaigns must accept valid inline
``targets[]`` (previously rejected with ``Target is not valid for asset type
'combined'`` because the validator only mapped asset types).

D2: duplicate inline targets must be rejected with a controlled validation
response instead of a database ``IntegrityError`` (HTTP 500) leaking internals.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.session import get_db
from app.main import app as fastapi_app
from app.models.asset import Asset
from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.models.finding import Finding
from app.models.scan import ScanJob, ScanJobStatus
from app.services.nuclei_service import upsert_nuclei_finding


def _override_db(db_session):
    def _gen():
        yield db_session

    return _gen


@pytest.fixture
def client(db_session):
    """TestClient backed by the isolated, rollback-managed test session."""

    fastapi_app.dependency_overrides[get_db] = _override_db(db_session)
    try:
        with TestClient(fastapi_app) as c:
            yield c
    finally:
        fastapi_app.dependency_overrides.pop(get_db, None)


def _make_campaign(client, assessment_type, targets=None, name=None):
    payload = {"name": name or f"c-{uuid.uuid4().hex[:8]}", "assessment_type": assessment_type}
    if targets is not None:
        payload["targets"] = targets
    return client.post("/api/v1/campaigns", json=payload)


def _target(target, title="t"):
    return {"title": title, "target": target}


# ---------------------------------------------------------------------------
# D1 — inline target validation for all supported assessment types
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "assessment_type,target",
    [
        ("combined", "web.example.test"),  # combined + valid web/host target
        ("combined", "http://web.example.test"),  # combined + valid web application target
        ("combined", "10.0.0.0/24"),  # combined + network target
        # (host_network + domain is intentionally NOT accepted here: a domain is a
        # web application and belongs to web_application/combined campaigns.)
        ("host_network", "10.0.0.5"),  # host_network + ip target
        ("host_network", "10.0.0.0/24"),  # host_network + valid network target
        ("web_application", "web.example.test"),  # web_application + bare domain
        ("web_application", "http://web.example.test"),  # web_application + valid web URL
        ("web_application", "https://app.example.test/login"),
    ],
)
def test_d1_valid_inline_target_accepted(client, assessment_type, target):
    r = _make_campaign(client, assessment_type, [_target(target)])
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["assessment_type"] == assessment_type
    assert body["target_count"] == 1


@pytest.mark.parametrize(
    "assessment_type,target",
    [
        ("combined", "http://bad host!.test"),  # invalid target syntax
        ("combined", "not a valid host!"),
        ("host_network", "!!invalid!!"),
        ("host_network", "web.example.test"),  # domain is a web application, not host/network
        ("web_application", "10.0.0.0/24"),  # network target is not a web target
        ("web_application", "not a url"),
    ],
)
def test_d1_invalid_target_rejected(client, assessment_type, target):
    r = _make_campaign(client, assessment_type, [_target(target)])
    assert r.status_code == 422, r.text
    assert "detail" in r.json() or "error" in r.json()


def test_d1_asset_based_target_creation_still_works(client, db_session):
    """Creating a campaign with an existing asset_id inline still succeeds."""

    asset = Asset(name="host-1", asset_type="host", identifier="10.0.0.9")
    db_session.add(asset)
    db_session.commit()
    db_session.refresh(asset)

    r = _make_campaign(
        client,
        "combined",
        [{"title": "host-1", "target": "ignored", "asset_id": str(asset.id)}],
    )
    assert r.status_code == 201, r.text
    detail = client.get(f"/api/v1/campaigns/{r.json()['id']}").json()
    assert detail["target_count"] == 1
    assert detail["targets"][0]["target"] == "10.0.0.9"
    assert detail["targets"][0]["asset_id"] == str(asset.id)


# ---------------------------------------------------------------------------
# D2 — duplicate inline targets are controlled, never a 500
# ---------------------------------------------------------------------------


def _assert_no_records(db_session):
    campaigns = list(db_session.scalars(select(AssessmentCampaign)))
    assert not [c for c in campaigns if c.name.startswith("dup-")], "campaign leaked"


def test_d2_exact_duplicate_rejected(client, db_session):
    r = _make_campaign(
        client,
        "combined",
        [_target("10.0.0.5"), _target("10.0.0.5")],
        name="dup-exact",
    )
    assert r.status_code in (400, 409, 422), r.text
    body = r.text.lower()
    assert "sqlalchemy" not in body and "postgres" not in body
    assert "unique" not in body and "traceback" not in body
    _assert_no_records(db_session)


def test_d2_case_insensitive_duplicate_rejected(client, db_session):
    r = _make_campaign(
        client,
        "combined",
        [_target("WEB.EXAMPLE.TEST"), _target("web.example.test")],
        name="dup-case",
    )
    assert r.status_code in (400, 409, 422), r.text
    _assert_no_records(db_session)


def test_d2_equivalent_url_duplicate_rejected(client, db_session):
    """URLs differing only in host case share the same canonical key."""

    r = _make_campaign(
        client,
        "combined",
        [_target("http://Example.com"), _target("http://example.com")],
        name="dup-url",
    )
    assert r.status_code in (400, 409, 422), r.text
    _assert_no_records(db_session)


def test_d2_duplicate_independent_of_title(client, db_session):
    """Duplicates keyed only on target, matching the DB unique index."""

    r = _make_campaign(
        client,
        "combined",
        [_target("10.0.0.5", title="a"), _target("10.0.0.5", title="b")],
        name="dup-title",
    )
    assert r.status_code in (400, 409, 422), r.text
    _assert_no_records(db_session)


def test_d2_invalid_plus_duplicate_combination(client, db_session):
    r = _make_campaign(
        client,
        "combined",
        [_target("!!bad!!"), _target("10.0.0.5"), _target("10.0.0.5")],
        name="dup-mixed",
    )
    assert r.status_code in (400, 409, 422), r.text
    body = r.text.lower()
    assert "sqlalchemy" not in body and "traceback" not in body
    _assert_no_records(db_session)


def test_d2_no_partial_records_after_rejection(client, db_session):
    """No campaign and no target rows survive a rejected duplicate creation."""

    name = "dup-atomic"
    r = _make_campaign(
        client, "combined", [_target("10.0.0.7"), _target("10.0.0.7")], name=name
    )
    assert r.status_code in (400, 409, 422)
    campaigns = db_session.scalars(
        select(AssessmentCampaign).where(AssessmentCampaign.name == name)
    ).all()
    assert not campaigns
    targets = db_session.scalars(
        select(CampaignTarget).where(CampaignTarget.target == "10.0.0.7")
    ).all()
    assert not targets


# ---------------------------------------------------------------------------
# D3 — regression: Nuclei severity "info" maps to "informational" on persist
# ---------------------------------------------------------------------------


def _seed_nuclei_target(db_session):
    campaign = AssessmentCampaign(
        name=f"nuclei-sev-{uuid.uuid4().hex[:8]}", assessment_type="combined"
    )
    db_session.add(campaign)
    db_session.flush()
    target = CampaignTarget(
        campaign_id=campaign.id,
        title="nuclei-target",
        target="web.example.test",
        position=0,
    )
    db_session.add(target)
    db_session.flush()
    job = ScanJob(
        campaign_target_id=target.id,
        scanner_type="nuclei",
        status=ScanJobStatus.COMPLETED,
    )
    db_session.add(job)
    db_session.flush()
    return campaign, job


def test_d3_nuclei_info_severity_persisted_as_informational(db_session):
    """The lowest Nuclei tier 'info' must be stored as the enum's
    canonical value 'informational' at the persistence boundary."""

    campaign, job = _seed_nuclei_target(db_session)
    upsert_nuclei_finding(
        db_session,
        job,
        {
            "key": "nuclei:info-template",
            "title": "Info finding",
            "severity": "info",
            "evidence": "matched",
        },
        campaign_id=campaign.id,
        asset_id=None,
    )
    db_session.commit()

    finding = db_session.scalar(
        select(Finding).where(Finding.scanner_finding_id == "nuclei:info-template")
    )
    assert finding is not None
    assert finding.severity == "informational"
"""Focused tests for campaign-target -> Asset auto-registration (Task 2/3)."""

from __future__ import annotations

from sqlalchemy import select

from app.db.session import get_db
from app.main import app as fastapi_app
from app.models.asset import Asset
from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.services.asset_registry import resolve_assets_for_targets
from app.services.validators import canonical_identity

import pytest
from fastapi.testclient import TestClient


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


def _count(db, model):
    return len(list(db.scalars(select(model)).all()))


def _make(client, targets):
    return client.post(
        "/api/v1/campaigns",
        json={
            "name": "Asset Integration Campaign",
            "assessment_type": "combined",
            "targets": targets,
        },
    )


# 1. New IP target creates one Asset
def test_new_ip_creates_asset(client, db_session):
    before = _count(db_session, Asset)
    r = _make(client, [{"title": "TESTDEV01", "target": "10.2.1.15"}])
    assert r.status_code == 201, r.text
    assert _count(db_session, Asset) == before + 1
    asset = db_session.scalars(select(Asset)).all()[-1]
    assert asset.identifier == "10.2.1.15"
    assert asset.asset_type == "host"


# 2. New domain target creates one Asset
def test_new_domain_creates_asset(client, db_session):
    before = _count(db_session, Asset)
    r = _make(client, [{"title": "API-PRODUCTION", "target": "api.example.com"}])
    assert r.status_code == 201, r.text
    assert _count(db_session, Asset) == before + 1


# 3. New web URL creates one Asset
def test_new_url_creates_asset(client, db_session):
    before = _count(db_session, Asset)
    r = _make(client, [{"title": "PROD-WEB01", "target": "https://example.com"}])
    assert r.status_code == 201, r.text
    assert _count(db_session, Asset) == before + 1
    asset = db_session.scalars(select(Asset)).all()[-1]
    assert asset.asset_type == "web_application"


# 4. Existing IP match prevents duplicate creation (different name, same IP)
def test_existing_ip_no_duplicate(client, db_session):
    db_session.add(Asset(name="TESTDEV01", asset_type="host", identifier="10.2.1.15"))
    db_session.flush()
    before = _count(db_session, Asset)
    r = _make(client, [{"title": "NEW-SERVER", "target": "10.2.1.15"}])
    assert r.status_code == 201, r.text
    assert _count(db_session, Asset) == before


# 5. Existing name match prevents duplicate creation
def test_existing_name_no_duplicate(client, db_session):
    db_session.add(Asset(name="TESTDEV01", asset_type="host", identifier="10.2.1.15"))
    db_session.flush()
    before = _count(db_session, Asset)
    r = _make(client, [{"title": "TESTDEV01", "target": "10.2.1.20"}])
    assert r.status_code == 201, r.text
    assert _count(db_session, Asset) == before


# 6/7. Existing domain match (case / trailing slash insensitive)
def test_existing_domain_no_duplicate(client, db_session):
    db_session.add(
        Asset(
            name="PROD-WEB01",
            asset_type="web_application",
            identifier="https://Example.com/",
        )
    )
    db_session.flush()
    before = _count(db_session, Asset)
    r = _make(client, [{"title": "NEW-WEB", "target": "example.com"}])
    assert r.status_code == 201, r.text
    assert _count(db_session, Asset) == before


# 8. URL normalization: https://x.com == https://x.com/
def test_url_normalization_no_duplicate(client, db_session):
    db_session.add(Asset(name="WEB", asset_type="web_application", identifier="https://x.com"))
    db_session.flush()
    before = _count(db_session, Asset)
    r = _make(client, [{"title": "WEB2", "target": "https://x.com/"}])
    assert r.status_code == 201, r.text
    assert _count(db_session, Asset) == before


# 9. Multiple new targets create the correct number of Assets
def test_multiple_targets_create_assets(client, db_session):
    before = _count(db_session, Asset)
    r = _make(
        client,
        [
            {"title": "A", "target": "10.0.0.1"},
            {"title": "B", "target": "https://b.example.com"},
            {"title": "C", "target": "c.example.com"},
        ],
    )
    assert r.status_code == 201, r.text
    assert _count(db_session, Asset) == before + 3


# 10. Mixed existing + new reuses existing, creates only missing
def test_mixed_existing_and_new(client, db_session):
    db_session.add(Asset(name="EXIST", asset_type="host", identifier="10.0.0.9"))
    db_session.flush()
    before = _count(db_session, Asset)
    r = _make(
        client,
        [
            {"title": "EXIST", "target": "10.0.0.9"},  # reuse
            {"title": "NEW", "target": "10.0.0.10"},  # create
        ],
    )
    assert r.status_code == 201, r.text
    assert _count(db_session, Asset) == before + 1


# 11. Duplicate targets within the same campaign rejected (existing contract = 422)
def test_duplicate_within_payload_rejected(client, db_session):
    before = _count(db_session, Asset)
    r = _make(
        client,
        [{"title": "A", "target": "10.0.0.1"}, {"title": "B", "target": "10.0.0.1"}],
    )
    assert r.status_code == 422, r.text
    assert _count(db_session, Asset) == before


# 12. Campaign creation failure rolls back new Assets
def test_failure_rolls_back_assets(client, db_session):
    before_assets = _count(db_session, Asset)
    before_targets = _count(db_session, CampaignTarget)
    # second target is invalid for 'combined' -> whole request fails
    r = _make(
        client,
        [
            {"title": "GOOD", "target": "10.0.0.1"},
            {"title": "BAD", "target": "!!not a target!!"},
        ],
    )
    assert r.status_code == 422, r.text
    assert _count(db_session, Asset) == before_assets
    assert _count(db_session, CampaignTarget) == before_targets


# 13. Repeated submission does not create duplicate Assets
def test_repeated_submission_no_duplicates(client, db_session):
    r1 = _make(client, [{"title": "HOST", "target": "10.9.9.9"}])
    assert r1.status_code == 201, r1.text
    count_after_first = _count(db_session, Asset)
    r2 = _make(client, [{"title": "HOST", "target": "10.9.9.9"}])
    assert r2.status_code == 201, r2.text
    assert _count(db_session, Asset) == count_after_first


# 14. Concurrent/submitted resolves cannot create duplicate Assets
def test_resolve_same_identity_single_asset(client, db_session):
    count_before = _count(db_session, Asset)
    resolved = resolve_assets_for_targets(
        db_session, [("CONCURRENT-HOST", "192.0.2.77")] * 3
    )
    ids = {a.id for a in resolved.values()}
    assert len(ids) == 1, "same identity must resolve to a single Asset"
    assert _count(db_session, Asset) == count_before + 1


# 15. Existing Asset records remain intact
def test_existing_records_preserved(client, db_session):
    db_session.add(Asset(name="KEEP", asset_type="host", identifier="10.5.5.5"))
    db_session.flush()
    asset_id = db_session.scalars(select(Asset)).all()[-1].id
    r = _make(client, [{"title": "NEW", "target": "10.5.5.6"}])
    assert r.status_code == 201, r.text
    kept = db_session.get(Asset, asset_id)
    assert kept is not None and kept.identifier == "10.5.5.5"


# Campaign target associated with the correct Asset
def test_target_associated_with_asset(client, db_session):
    db_session.add(Asset(name="ASSOC", asset_type="host", identifier="10.7.7.7"))
    db_session.flush()
    r = _make(client, [{"title": "ASSOC", "target": "10.7.7.7"}])
    assert r.status_code == 201, r.text
    cid = r.json()["id"]
    campaign = db_session.get(AssessmentCampaign, cid)
    assert len(campaign.targets) == 1
    target = campaign.targets[0]
    assert target.asset_id is not None
    asset = db_session.get(Asset, target.asset_id)
    assert canonical_identity(asset.identifier) == canonical_identity("10.7.7.7")


# Canonicalization unit checks
def test_canonical_identity_rules():
    assert canonical_identity("10.0.0.1") == canonical_identity("10.0.0.1")
    assert canonical_identity("https://X.com") == canonical_identity("https://x.com/")
    assert canonical_identity("https://x.com") != canonical_identity("https://x.com/app")
    assert canonical_identity("Example.COM") == canonical_identity("example.com")
    # Two different IPs are never duplicates
    assert canonical_identity("10.0.0.1") != canonical_identity("10.0.0.2")

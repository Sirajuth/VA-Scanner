"""Individual assessment management: edit, archive, re-run, separation.

Covers the acceptance matrix for individual assessments being managed as a
first-class product concept instead of as ordinary campaigns:

1.  they never appear in the campaign listing,
2.  campaign counts exclude them,
3.  the individual listing/count stays correct,
4.  edit works for an idle assessment,
5.  edit is rejected while a scan runs,
6.  historical scan evidence is unchanged after editing,
7.  archive removes it from the active listing,
8.  findings/jobs/reports stay accessible after archiving,
9.  campaigns and their targets are unaffected by individual archive,
10. run-again adds jobs without destroying history,
11. authorization and RBAC are enforced,
12. duplicate run prevention.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import settings
from app.db.session import get_db
from app.main import app as fastapi_app
from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.models.scan import ScanJob, ScanJobStatus
from app.models.user import User
from app.security import ROLE_VIEWER, create_access_token, hash_password
from app.services.scan_orchestration import INDIVIDUAL_CAMPAIGN_NAME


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


@pytest.fixture
def container(db_session):
    campaign = AssessmentCampaign(
        name=INDIVIDUAL_CAMPAIGN_NAME, assessment_type="combined", status="completed"
    )
    db_session.add(campaign)
    db_session.flush()
    return campaign


def _target(db, container, *, title="Assessment A", target="10.10.0.11", archived=False):
    row = CampaignTarget(
        campaign_id=container.id,
        title=title,
        target=target,
        position=0,
        archived_at=None,
    )
    if archived:
        from datetime import datetime, timezone

        row.archived_at = datetime.now(timezone.utc)
    db.add(row)
    db.flush()
    return row


def _job(db, target, *, scanner="nmap", status=ScanJobStatus.COMPLETED, profile="quick", config="{}"):
    job = ScanJob(
        campaign_target_id=target.id,
        scanner_type=scanner,
        profile=profile,
        status=status,
        config_json=config,
    )
    db.add(job)
    db.flush()
    return job


def _real_campaign(db, name="Real Campaign"):
    campaign = AssessmentCampaign(name=name, assessment_type="combined", status="draft")
    db.add(campaign)
    db.flush()
    target = CampaignTarget(
        campaign_id=campaign.id, title="rc-target", target="192.0.2.50", position=0
    )
    db.add(target)
    db.flush()
    return campaign, target


# --- 1/2/3: presentation separation -----------------------------------------


def test_individual_container_hidden_from_campaign_listing(client, db_session, container):
    _real_campaign(db_session, name="Visible Campaign")
    _target(db_session, container)
    r = client.get("/api/v1/campaigns")
    assert r.status_code == 200, r.text
    names = {c["name"] for c in r.json()["items"]}
    assert "Visible Campaign" in names
    assert INDIVIDUAL_CAMPAIGN_NAME not in names


def test_campaign_count_excludes_individual_container(client, db_session, container):
    _real_campaign(db_session, name="Only Real")
    _target(db_session, container)
    r = client.get("/api/v1/campaigns")
    assert r.json()["meta"]["total"] == 1


def test_dashboard_campaign_count_excludes_container(client, db_session, container):
    _real_campaign(db_session, name="Dashboard Real")
    _target(db_session, container)
    r = client.get("/api/v1/scans/dashboard")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["campaigns"]["total"] == 1
    assert all(c["name"] != INDIVIDUAL_CAMPAIGN_NAME for c in body["recent_campaigns"])


def test_individual_listing_hides_archived_by_default(client, db_session, container):
    active = _target(db_session, container, title="Active", target="10.1.1.1")
    archived = _target(db_session, container, title="Archived", target="10.1.1.2", archived=True)
    _job(db_session, active)
    _job(db_session, archived)
    ids = {row["assessment_id"] for row in client.get("/api/v1/scans/individual").json()}
    assert str(active.id) in ids
    assert str(archived.id) not in ids
    all_ids = {
        row["assessment_id"]
        for row in client.get("/api/v1/scans/individual?include_archived=true").json()
    }
    assert {str(active.id), str(archived.id)} <= all_ids


# --- 4/5/6: edit --------------------------------------------------------------


def test_edit_idle_assessment(client, db_session, container):
    target = _target(db_session, container, title="Old name", target="10.2.2.2")
    _job(db_session, target, config='{"rate": 5}')
    r = client.put(
        f"/api/v1/scans/individual/{target.id}",
        json={"name": "New name", "profile": "standard", "config": {"rate": 9}},
    )
    assert r.status_code == 200, r.text
    db_session.refresh(target)
    assert target.title == "New name"
    assert target.saved_profile == "standard"
    assert target.saved_config_json == '{"rate": 9}'


def test_edit_rejected_while_scan_running(client, db_session, container):
    target = _target(db_session, container)
    _job(db_session, target, status=ScanJobStatus.RUNNING)
    r = client.put(
        f"/api/v1/scans/individual/{target.id}", json={"name": "Should not apply"}
    )
    assert r.status_code == 409
    db_session.refresh(target)
    assert target.title != "Should not apply"


def test_edit_preserves_historical_scan_evidence(client, db_session, container):
    target = _target(db_session, container, target="10.3.3.3")
    job = _job(db_session, target, profile="quick", config='{"rate": 5}')
    original = (job.profile, job.config_json, job.campaign_target_id)
    client.put(
        f"/api/v1/scans/individual/{target.id}",
        json={"profile": "comprehensive", "config": {"rate": 50}},
    )
    db_session.refresh(job)
    assert (job.profile, job.config_json, job.campaign_target_id) == original


def test_edit_target_requires_authorization_and_validates(client, db_session, container):
    target = _target(db_session, container, target="10.4.4.4")
    _job(db_session, target)
    denied = client.put(
        f"/api/v1/scans/individual/{target.id}",
        json={"target": "10.4.4.5", "authorization_acknowledged": False},
    )
    assert denied.status_code == 422
    invalid = client.put(
        f"/api/v1/scans/individual/{target.id}",
        json={"target": "not a target!!", "authorization_acknowledged": True},
    )
    assert invalid.status_code == 422
    ok = client.put(
        f"/api/v1/scans/individual/{target.id}",
        json={"target": "10.4.4.5", "authorization_acknowledged": True},
    )
    assert ok.status_code == 200, ok.text
    db_session.refresh(target)
    assert target.target == "10.4.4.5"


def test_edit_rejects_real_campaign_target(client, db_session):
    _campaign, real_target = _real_campaign(db_session)
    r = client.put(f"/api/v1/scans/individual/{real_target.id}", json={"name": "x"})
    assert r.status_code == 404


# --- 7/8/9: archive -----------------------------------------------------------


def test_archive_removes_from_active_listing_and_preserves_history(
    client, db_session, container
):
    target = _target(db_session, container, target="10.5.5.5")
    job = _job(db_session, target)
    r = client.post(f"/api/v1/scans/individual/{target.id}/archive", json={"reason": "done"})
    assert r.status_code == 200, r.text
    assert r.json()["already_archived"] is False
    # Removed from active listing...
    active_ids = {x["assessment_id"] for x in client.get("/api/v1/scans/individual").json()}
    assert str(target.id) not in active_ids
    # ...but the target, job and detail remain accessible.
    db_session.expire_all()
    assert db_session.get(CampaignTarget, target.id) is not None
    assert db_session.get(ScanJob, job.id) is not None
    detail = client.get(f"/api/v1/scans/individual/{target.id}")
    assert detail.status_code == 200, detail.text
    assert detail.json()["archived_at"] is not None

    restored = client.post(f"/api/v1/scans/individual/{target.id}/restore")
    assert restored.json()["restored"] is True
    active_ids = {x["assessment_id"] for x in client.get("/api/v1/scans/individual").json()}
    assert str(target.id) in active_ids


def test_archive_rejected_while_scan_running(client, db_session, container):
    target = _target(db_session, container)
    _job(db_session, target, status=ScanJobStatus.QUEUED)
    r = client.post(f"/api/v1/scans/individual/{target.id}/archive", json={})
    assert r.status_code == 409
    db_session.refresh(target)
    assert target.archived_at is None


def test_archive_leaves_campaigns_and_container_untouched(client, db_session, container):
    campaign, campaign_target = _real_campaign(db_session, name="Must Survive")
    target = _target(db_session, container, target="10.6.6.6")
    _job(db_session, target)
    client.post(f"/api/v1/scans/individual/{target.id}/archive", json={})
    db_session.expire_all()
    assert db_session.get(AssessmentCampaign, container.id) is not None
    assert db_session.get(AssessmentCampaign, campaign.id) is not None
    assert db_session.get(CampaignTarget, campaign_target.id) is not None


# --- 10/12: run again ----------------------------------------------------------


def test_run_again_creates_new_jobs_and_keeps_history(client, db_session, container):
    target = _target(db_session, container, target="10.7.7.7")
    old = _job(db_session, target, status=ScanJobStatus.COMPLETED)
    r = client.post(
        f"/api/v1/scans/individual/{target.id}/run",
        json={"authorization_acknowledged": True},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["job_ids"]
    assert str(old.id) not in body["job_ids"]
    assert db_session.get(ScanJob, old.id) is not None


def test_run_again_requires_authorization(client, db_session, container):
    target = _target(db_session, container, target="10.8.8.8")
    _job(db_session, target, status=ScanJobStatus.COMPLETED)
    r = client.post(
        f"/api/v1/scans/individual/{target.id}/run",
        json={"authorization_acknowledged": False},
    )
    assert r.status_code == 422


def test_run_again_prevents_duplicate_active_run(client, db_session, container):
    target = _target(db_session, container, target="10.9.9.9")
    _job(db_session, target, scanner="nmap", status=ScanJobStatus.RUNNING, config="{}")
    r = client.post(
        f"/api/v1/scans/individual/{target.id}/run",
        json={"authorization_acknowledged": True},
    )
    assert r.status_code == 409


# --- 11: authorization / RBAC -------------------------------------------------


@pytest.fixture
def auth_client(db_session, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENABLED", True)

    def _override():
        yield db_session

    fastapi_app.dependency_overrides[get_db] = _override
    try:
        with TestClient(fastapi_app) as c:
            yield c
    finally:
        fastapi_app.dependency_overrides.pop(get_db, None)


def _viewer_token(db):
    user = User(
        email=f"viewer-{uuid.uuid4().hex[:6]}@x.local",
        hashed_password=hash_password("Str0ngPass123!"),
        role=ROLE_VIEWER,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return create_access_token(user_id=str(user.id), role=user.role)


def test_rbac_unauthenticated_actions_rejected(auth_client, db_session, container):
    target = _target(db_session, container)
    _job(db_session, target)
    assert auth_client.put(f"/api/v1/scans/individual/{target.id}", json={"name": "x"}).status_code == 401
    assert auth_client.post(f"/api/v1/scans/individual/{target.id}/archive", json={}).status_code == 401
    assert auth_client.post(f"/api/v1/scans/individual/{target.id}/run", json={"authorization_acknowledged": True}).status_code == 401


def test_rbac_viewer_cannot_mutate(auth_client, db_session, container):
    token = _viewer_token(db_session)
    headers = {"Authorization": f"Bearer {token}"}
    target = _target(db_session, container)
    _job(db_session, target)
    assert auth_client.put(f"/api/v1/scans/individual/{target.id}", json={"name": "x"}, headers=headers).status_code == 403
    assert auth_client.post(f"/api/v1/scans/individual/{target.id}/archive", json={}, headers=headers).status_code == 403
    # Reads stay available to a viewer.
    assert auth_client.get(f"/api/v1/scans/individual/{target.id}", headers=headers).status_code == 200


def test_actions_are_audited(client, db_session, container):
    from app.models.report import AuditLog

    target = _target(db_session, container, target="10.10.10.10")
    _job(db_session, target)
    client.put(f"/api/v1/scans/individual/{target.id}", json={"name": "Audited"})
    client.post(f"/api/v1/scans/individual/{target.id}/archive", json={"reason": "audit"})
    actions = {
        row.action
        for row in db_session.scalars(
            select(AuditLog).where(AuditLog.resource_id == str(target.id))
        )
    }
    assert {"individual_assessment.edit", "individual_assessment.archive"} <= actions

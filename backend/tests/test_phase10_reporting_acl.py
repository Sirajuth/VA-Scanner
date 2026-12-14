"""Phase 10 - reporting endpoint authorization.

POST /reports (job creation) and POST /reports/{id}/cancel|retry mutate
queued/completed work, so they must require ``operator``; reads stay at
``viewer``. Tests run with ``AUTH_ENABLED=true`` and a real bearer token.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import settings
from app.db.session import get_db
from app.main import app as fastapi_app
from app.models.campaign import AssessmentCampaign
from app.models.report import Report, ReportFormat, ReportStatus, ReportType
from app.models.user import User
from app.security import (
    ROLE_ADMIN,
    ROLE_OPERATOR,
    ROLE_VIEWER,
    create_access_token,
    hash_password,
)

from app.services.reporting import storage


def _override_db(db_session):
    def _gen():
        yield db_session

    return _gen


def _token_for(user) -> str:
    return create_access_token(user_id=str(user.id), role=user.role)


def _seed_campaign(db) -> AssessmentCampaign:
    campaign = AssessmentCampaign(name="acl-campaign", assessment_type="combined", status="completed")
    db.add(campaign)
    db.commit()
    db.refresh(campaign)
    return campaign


def _seed_report(db, campaign, status=ReportStatus.COMPLETED) -> Report:
    report = Report(
        campaign_id=campaign.id,
        name="acl-report",
        report_type=ReportType.CAMPAIGN_ASSESSMENT,
        version=1,
        format=ReportFormat.PDF,
        formats_json=json.dumps([ReportFormat.PDF]),
        status=status,
        filters_json="{}",
        snapshot_meta_json="{}",
        summary_json="null",
        requested_by="user",
    )
    db.add(report)
    db.flush()
    snapshot_path = storage.snapshot_path(report.id)
    storage.write_bytes(snapshot_path, b"null")
    # Record the snapshot on the row: retry regenerates from it and refuses to
    # run when the stored path is missing.
    report.snapshot_path = str(snapshot_path)
    db.commit()
    db.refresh(report)
    return report


@pytest.fixture
def acl_client(db_session, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENABLED", True)
    fastapi_app.dependency_overrides[get_db] = _override_db(db_session)
    try:
        with TestClient(fastapi_app) as c:
            yield c
    finally:
        fastapi_app.dependency_overrides.pop(get_db, None)


def _mk_user(db, role):
    u = User(
        email=f"{role}@x.local",
        hashed_password=hash_password("Str0ngPass123!"),
        role=role,
        is_active=True,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def test_viewer_cannot_create_report(acl_client, db_session):
    campaign = _seed_campaign(db_session)
    u = _mk_user(db_session, ROLE_VIEWER)
    r = acl_client.post(
        "/api/v1/reports",
        json={"campaign_id": str(campaign.id), "report_type": "technical"},
        headers={"Authorization": f"Bearer {_token_for(u)}"},
    )
    assert r.status_code == 403, r.text
    assert db_session.scalar(select(Report)) is None


def test_viewer_cannot_cancel_report(acl_client, db_session):
    campaign = _seed_campaign(db_session)
    report = _seed_report(db_session, campaign)
    u = _mk_user(db_session, ROLE_VIEWER)
    r = acl_client.post(
        f"/api/v1/reports/{report.id}/cancel",
        headers={"Authorization": f"Bearer {_token_for(u)}"},
    )
    assert r.status_code == 403, r.text
    db_session.refresh(report)
    assert report.status == ReportStatus.COMPLETED
    assert report.cancel_requested is False


def test_viewer_cannot_retry_report(acl_client, db_session):
    campaign = _seed_campaign(db_session)
    report = _seed_report(db_session, campaign, status=ReportStatus.FAILED)
    report.error_message = "boom"
    db_session.commit()
    u = _mk_user(db_session, ROLE_VIEWER)
    r = acl_client.post(
        f"/api/v1/reports/{report.id}/retry",
        headers={"Authorization": f"Bearer {_token_for(u)}"},
    )
    assert r.status_code == 403, r.text
    db_session.refresh(report)
    assert report.status == ReportStatus.FAILED
    assert report.retry_count == 0


def test_no_token_mutation_rejected(acl_client):
    r = acl_client.post("/api/v1/reports", json={"campaign_id": None, "report_type": "executive"})
    assert r.status_code == 401
    r = acl_client.post("/api/v1/reports/00000000-0000-0000-0000-000000000000/cancel")
    assert r.status_code == 401


def test_operator_can_create_report(acl_client, db_session):
    campaign = _seed_campaign(db_session)
    u = _mk_user(db_session, ROLE_OPERATOR)
    r = acl_client.post(
        "/api/v1/reports",
        json={"campaign_id": str(campaign.id), "report_type": "technical"},
        headers={"Authorization": f"Bearer {_token_for(u)}"},
    )
    assert r.status_code in (200, 201, 202), r.text
    body = r.json()
    assert body["status"] == ReportStatus.QUEUED


def test_operator_can_retry_report(acl_client, db_session):
    campaign = _seed_campaign(db_session)
    report = _seed_report(db_session, campaign, status=ReportStatus.FAILED)
    report.error_message = "boom"
    db_session.commit()
    u = _mk_user(db_session, ROLE_OPERATOR)
    r = acl_client.post(
        f"/api/v1/reports/{report.id}/retry",
        headers={"Authorization": f"Bearer {_token_for(u)}"},
    )
    assert r.status_code == 200, r.text
    db_session.refresh(report)
    assert report.retry_count == 1


def test_admin_can_cancel_report(acl_client, db_session):
    campaign = _seed_campaign(db_session)
    report = _seed_report(db_session, campaign, status=ReportStatus.QUEUED)
    u = _mk_user(db_session, ROLE_ADMIN)
    r = acl_client.post(
        f"/api/v1/reports/{report.id}/cancel",
        headers={"Authorization": f"Bearer {_token_for(u)}"},
    )
    assert r.status_code == 200, r.text
    db_session.refresh(report)
    assert report.status == ReportStatus.CANCELLED
    assert report.cancel_requested is True

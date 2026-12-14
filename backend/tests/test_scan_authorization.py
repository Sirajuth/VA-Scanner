"""Regression tests for explicit scan authorization acknowledgement.

Covers every scan launch path: direct Nmap/Nuclei/ZAP job creation, dispatch,
individual assessments, combined and campaign runs, plus the dispatch-level
guard. Authorization must be an explicit acknowledgement; missing or false
values are rejected and no job may be created or dispatched after rejection.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import settings
from app.db.session import get_db
from app.main import app as fastapi_app
from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.models.scan import ScanJob
from app.services import scan_orchestration as orch
from app.services.dispatch_service import (
    UnauthorizedDispatchError,
    dispatch_job,
)
from app.services.nmap_service import create_nmap_job, validate_scan_request
from app.services.nuclei_service import create_nuclei_job, validate_nuclei_scan_request
from app.services.queue_service import create_job
from app.services.validators import (
    AUTHORIZATION_REQUIRED_MESSAGE,
    require_scan_authorization,
)
from app.services.zap_service import create_zap_job, validate_zap_scan_request

HOST_TARGET = "192.0.2.10"
WEB_TARGET = "https://app.example.test"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def client(db_session):
    def _override_db():
        yield db_session

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(fastapi_app) as c:
            yield c
    finally:
        fastapi_app.dependency_overrides.pop(get_db, None)


def _campaign(db_session, targets, assessment_type="combined"):
    campaign = AssessmentCampaign(
        name=f"c-{uuid.uuid4().hex[:8]}",
        assessment_type=assessment_type,
        status="draft",
    )
    db_session.add(campaign)
    db_session.flush()
    for idx, value in enumerate(targets):
        db_session.add(
            CampaignTarget(
                campaign_id=campaign.id, title=value, target=value, position=idx
            )
        )
    db_session.commit()
    db_session.refresh(campaign)
    return campaign


def _target(db_session, value=HOST_TARGET):
    return _campaign(db_session, (value,)).targets[0]


def _jobs(db_session):
    return list(db_session.scalars(select(ScanJob)))


def _create_scanner_job(db_session, scanner, target, acknowledged):
    """Create one scanner-specific job through its validator + creator."""
    if scanner == "nmap":
        prepared, errors = validate_scan_request(target, "quick", {}, acknowledged)
        assert prepared is not None, errors
        return create_nmap_job(db_session, prepared)
    if scanner == "nuclei":
        prepared, errors = validate_nuclei_scan_request(target, "quick", {}, acknowledged)
        assert prepared is not None, errors
        return create_nuclei_job(db_session, prepared)
    prepared, errors = validate_zap_scan_request(target, "quick", {}, acknowledged)
    assert prepared is not None, errors
    return create_zap_job(db_session, prepared)


def _create_plan_jobs(db_session, target, scanners, acknowledged, active=False):
    return orch.create_jobs_for_plan(
        db_session,
        campaign_target_id=str(target.id),
        scanners=scanners,
        profile="quick",
        authorization_acknowledged=acknowledged,
        active_scan_confirmed=active,
        dispatch=False,
    )


# ---------------------------------------------------------------------------
# Unit level: the acknowledgement gate itself
# ---------------------------------------------------------------------------


def test_require_scan_authorization_accepts_explicit_true():
    require_scan_authorization(True)


@pytest.mark.parametrize("value", [None, False, "yes", 1, 0, ""])
def test_require_scan_authorization_rejects_non_true(value):
    with pytest.raises(Exception) as excinfo:
        require_scan_authorization(value)
    assert getattr(excinfo.value, "status_code", None) == 422
    assert excinfo.value.detail == AUTHORIZATION_REQUIRED_MESSAGE


# ---------------------------------------------------------------------------
# Missing acknowledgement
# ---------------------------------------------------------------------------


def test_create_scan_job_missing_acknowledgement_rejected(client, db_session):
    target = _target(db_session)
    r = client.post(
        "/api/v1/scans",
        json={"campaign_target_id": str(target.id), "scanner_type": "nuclei"},
    )
    assert r.status_code == 422
    assert r.json()["error"]["detail"] == AUTHORIZATION_REQUIRED_MESSAGE
    assert _jobs(db_session) == []


@pytest.mark.parametrize("scanner", ["nmap", "nuclei", "zap"])
def test_plan_missing_acknowledgement_creates_nothing(db_session, scanner):
    target = _target(db_session, WEB_TARGET if scanner == "zap" else HOST_TARGET)
    # The plan-level gate rejects before any scanner or DB work.
    with pytest.raises(HTTPException) as excinfo:
        _create_plan_jobs(db_session, target, [scanner], False)
    assert excinfo.value.status_code == 422
    assert excinfo.value.detail == AUTHORIZATION_REQUIRED_MESSAGE
    assert _jobs(db_session) == []


# ---------------------------------------------------------------------------
# Explicit false acknowledgement
# ---------------------------------------------------------------------------


def test_create_scan_job_explicit_false_rejected(client, db_session):
    target = _target(db_session)
    r = client.post(
        "/api/v1/scans",
        json={
            "campaign_target_id": str(target.id),
            "scanner_type": "nuclei",
            "authorization_acknowledged": False,
        },
    )
    assert r.status_code == 422
    assert _jobs(db_session) == []


@pytest.mark.parametrize("scanner", ["nmap", "nuclei"])
def test_validator_explicit_false_rejected(db_session, scanner):
    target = _target(db_session)
    if scanner == "nmap":
        prepared, errors = validate_scan_request(target, "quick", {}, False)
    else:
        prepared, errors = validate_nuclei_scan_request(target, "quick", {}, False)
    assert prepared is None
    assert any("authorization acknowledgement" in e for e in errors)


@pytest.mark.parametrize("acknowledged", [None, False])
def test_zap_passive_requires_acknowledgement(db_session, acknowledged):
    # Regression: passive ZAP previously skipped the acknowledgement gate.
    target = _target(db_session, WEB_TARGET)
    prepared, errors = validate_zap_scan_request(target, "quick", {}, acknowledged)
    assert prepared is None
    assert any("authorization acknowledgement" in e for e in errors)


def test_zap_active_requires_acknowledgement(db_session):
    target = _target(db_session, WEB_TARGET)
    config = {"scan_mode": "active", "enable_active_scan": True}
    prepared, errors = validate_zap_scan_request(target, "standard", config, False)
    assert prepared is None
    assert any("ACTIVE scan" in e for e in errors) or any(
        "authorization acknowledgement" in e for e in errors
    )


# ---------------------------------------------------------------------------
# Scanner-specific job creation never silently marks a job authorized
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scanner", ["nmap", "nuclei", "zap"])
def test_job_creator_refuses_unacknowledged_prepared_scan(db_session, scanner):
    target = _target(db_session, WEB_TARGET if scanner == "zap" else HOST_TARGET)
    if scanner == "nmap":
        prepared, _ = validate_scan_request(target, "quick", {}, True)
        prepared.authorization_acknowledged = False
        with pytest.raises(ValueError):
            create_nmap_job(db_session, prepared)
    elif scanner == "nuclei":
        prepared, _ = validate_nuclei_scan_request(target, "quick", {}, True)
        prepared.authorization_acknowledged = False
        with pytest.raises(ValueError):
            create_nuclei_job(db_session, prepared)
    else:
        prepared, _ = validate_zap_scan_request(target, "quick", {}, True)
        prepared.authorization_acknowledged = False
        with pytest.raises(ValueError):
            create_zap_job(db_session, prepared)


# ---------------------------------------------------------------------------
# Explicit true acknowledgement
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scanner", ["nmap", "nuclei", "zap"])
def test_scanner_job_persists_explicit_acknowledgement(db_session, scanner):
    target = _target(db_session, WEB_TARGET if scanner == "zap" else HOST_TARGET)
    job = _create_scanner_job(db_session, scanner, target, True)
    assert job.authorization_acknowledged is True
    assert job.authorized_at is not None


def test_create_scan_job_true_creates_authorized_job(client, db_session):
    target = _target(db_session)
    r = client.post(
        "/api/v1/scans",
        json={
            "campaign_target_id": str(target.id),
            "scanner_type": "nuclei",
            "authorization_acknowledged": True,
        },
    )
    assert r.status_code == 201, r.text
    assert r.json()["authorization_acknowledged"] is True
    jobs = _jobs(db_session)
    assert len(jobs) == 1 and jobs[0].authorization_acknowledged is True


# ---------------------------------------------------------------------------
# Dispatch-level guard
# ---------------------------------------------------------------------------


def test_dispatch_unauthorized_job_rejected_and_not_dispatched(db_session):
    target = _target(db_session)
    job = create_job(
        db_session,
        campaign_target_id=target.id,
        scanner_type="nuclei",
        profile="quick",
    )
    assert job.authorization_acknowledged is False
    with pytest.raises(UnauthorizedDispatchError):
        dispatch_job(db_session, job)
    db_session.refresh(job)
    assert job.celery_task_id is None
    assert job.status == "pending"


def test_dispatch_endpoint_unauthorized_job_rejected(client, db_session):
    target = _target(db_session)
    job = create_job(
        db_session,
        campaign_target_id=target.id,
        scanner_type="nuclei",
        profile="quick",
    )
    r = client.post(f"/api/v1/scans/{job.id}/dispatch")
    assert r.status_code == 422
    assert r.json()["error"]["detail"] == AUTHORIZATION_REQUIRED_MESSAGE
    db_session.refresh(job)
    assert job.celery_task_id is None


# ---------------------------------------------------------------------------
# Combined and campaign launch paths
# ---------------------------------------------------------------------------


def test_combined_assessment_creates_authorized_jobs(client, db_session):
    target = _target(db_session, HOST_TARGET)
    r = client.post(
        "/api/v1/scans/assess",
        json={
            "campaign_target_id": str(target.id),
            "profile": "quick",
            "authorization_acknowledged": True,
        },
    )
    assert r.status_code == 201, r.text
    jobs = _jobs(db_session)
    assert jobs and all(j.authorization_acknowledged is True for j in jobs)


def test_combined_assessment_without_acknowledgement_rejected(client, db_session):
    target = _target(db_session, HOST_TARGET)
    r = client.post(
        "/api/v1/scans/assess",
        json={"campaign_target_id": str(target.id), "profile": "quick"},
    )
    assert r.status_code == 422
    assert _jobs(db_session) == []


def test_campaign_combined_run_creates_authorized_jobs(client, db_session):
    campaign = _campaign(db_session, (HOST_TARGET, WEB_TARGET))
    r = client.post(
        f"/api/v1/scans/campaigns/{campaign.id}/start",
        json={
            "scanner_type": "combined",
            "profile": "quick",
            "authorization_acknowledged": True,
        },
    )
    assert r.status_code == 200, r.text
    jobs = _jobs(db_session)
    assert len(jobs) == r.json()["jobs_created"] == 4
    assert all(j.authorization_acknowledged is True for j in jobs)


def test_campaign_generic_non_nmap_run_requires_acknowledgement(client, db_session):
    # Regression: the non-Nmap campaign branch previously bypassed the gate.
    campaign = _campaign(db_session, (HOST_TARGET,))
    r = client.post(
        f"/api/v1/scans/campaigns/{campaign.id}/start",
        json={"scanner_type": "nuclei", "profile": "quick"},
    )
    assert r.status_code == 422
    assert _jobs(db_session) == []
    campaign_after = db_session.get(AssessmentCampaign, campaign.id)
    db_session.refresh(campaign_after)
    assert campaign_after.status == "draft"


# ---------------------------------------------------------------------------
# Existing authentication / RBAC restrictions are preserved
# ---------------------------------------------------------------------------


@pytest.fixture
def auth_client(client, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENABLED", True)
    yield client


def test_unauthenticated_scan_launch_rejected(auth_client, db_session):
    target = _target(db_session)
    r = auth_client.post(
        "/api/v1/scans/assess",
        json={
            "campaign_target_id": str(target.id),
            "profile": "quick",
            "authorization_acknowledged": True,
        },
    )
    assert r.status_code == 401
    assert _jobs(db_session) == []


def test_viewer_cannot_launch_scan(auth_client, db_session):
    from app.models.user import User
    from app.security import ROLE_VIEWER, create_access_token, hash_password

    user = User(
        email="viewer@x.local",
        hashed_password=hash_password("Str0ng!Pass123"),
        role=ROLE_VIEWER,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    token = create_access_token(user_id=str(user.id), role=ROLE_VIEWER)

    target = _target(db_session)
    r = auth_client.post(
        "/api/v1/scans/assess",
        json={
            "campaign_target_id": str(target.id),
            "profile": "quick",
            "authorization_acknowledged": True,
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 403
    assert _jobs(db_session) == []

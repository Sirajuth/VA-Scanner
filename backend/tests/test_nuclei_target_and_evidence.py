"""Nuclei target preservation and execution-evidence regressions."""

from __future__ import annotations

import uuid

import pytest

from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.services.nuclei_service import (
    _redact_argv,
    classify_coverage,
    validate_nuclei_scan_request,
)
from app.services.target_scope import validate_web_scan_target


@pytest.fixture
def web_target(db_session):
    campaign = AssessmentCampaign(
        name=f"nuc-{uuid.uuid4().hex[:8]}", assessment_type="combined", status="draft"
    )
    db_session.add(campaign)
    db_session.flush()
    row = CampaignTarget(
        campaign_id=campaign.id,
        title="web",
        target="https://app.example.test/portal/login?x=1",
        position=0,
    )
    db_session.add(row)
    db_session.commit()
    db_session.refresh(row)
    return row


# --- target preservation ---------------------------------------------------


def test_web_target_keeps_full_url():
    scope = validate_web_scan_target("https://app.example.test/portal/login?x=1")
    assert scope.ok is True
    assert scope.target == "https://app.example.test/portal/login?x=1"
    assert scope.kind == "url"


def test_web_target_keeps_scheme_and_port():
    scope = validate_web_scan_target("http://app.example.test:8080/app")
    assert scope.ok is True
    assert scope.target == "http://app.example.test:8080/app"


def test_web_target_rejects_non_http_scheme():
    scope = validate_web_scan_target("gopher://app.example.test/")
    assert scope.ok is False
    assert "scheme" in (scope.error or "").lower()


def test_web_target_rejects_option_injection():
    scope = validate_web_scan_target("https://app.example.test/-o/x")
    # A '-' inside the path is fine, but a target that *starts* with '-' is not.
    assert scope.ok is True
    assert validate_web_scan_target("-u https://x").ok is False


def test_web_target_rejects_link_local():
    scope = validate_web_scan_target("http://169.254.169.254/latest/meta-data/")
    assert scope.ok is False


def test_nuclei_scan_preserves_url(web_target):
    prepared, errors = validate_nuclei_scan_request(web_target, "quick", {}, True)
    assert errors == []
    assert prepared is not None
    assert prepared.target == "https://app.example.test/portal/login?x=1"
    assert prepared.target_kind == "url"


# --- coverage classification ----------------------------------------------


@pytest.mark.parametrize(
    "kwargs,expected",
    [
        # Zero matches but the full template set ran and exited cleanly.
        (dict(selected_templates=5547, exit_code=0, timed_out=False, cancelled=False, matches=0), "clean"),
        # Zero matches and no template evidence -> cannot claim coverage.
        (dict(selected_templates=None, exit_code=0, timed_out=False, cancelled=False, matches=0), "unverified"),
        (dict(selected_templates=0, exit_code=0, timed_out=False, cancelled=False, matches=0), "unverified"),
        # Timed out / cancelled / crashed is never "clean".
        (dict(selected_templates=5547, exit_code=None, timed_out=True, cancelled=False, matches=0), "unverified"),
        (dict(selected_templates=5547, exit_code=None, timed_out=False, cancelled=True, matches=0), "unverified"),
        (dict(selected_templates=5547, exit_code=2, timed_out=False, cancelled=False, matches=0), "unverified"),
        # Real matches are always findings.
        (dict(selected_templates=10, exit_code=0, timed_out=False, cancelled=False, matches=3), "findings"),
    ],
)
def test_classify_coverage(kwargs, expected):
    assert classify_coverage(**kwargs) == expected


def test_redact_argv_hides_template_ids():
    argv = ["nuclei", "-t", "gitlab-personal-access-token", "-u", "https://x"]
    assert _redact_argv(argv, ["gitlab-personal-access-token"]) == [
        "nuclei",
        "-t",
        "<redacted-template-id>",
        "-u",
        "https://x",
    ]

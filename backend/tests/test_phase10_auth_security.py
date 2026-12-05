"""Phase 10 — authentication, authorization and security-hardening tests.

Covers: password hashing (SEC-02 fix), JWT issue/validate/tamper, role
hierarchy, login rate limiting, bootstrap admin, endpoint authorization
(viewer/operator/admin), security headers (SEC-05), and production docs gating
(SEC-06). These run with ``AUTH_ENABLED`` toggled via the ``settings`` object.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.db.session import get_db
from app.main import app as fastapi_app
from app.models.user import User
from app.security import (
    ROLE_ADMIN,
    ROLE_OPERATOR,
    ROLE_VIEWER,
    create_access_token,
    decode_token,
    hash_password,
    login_limiter,
    role_at_least,
    verify_password,
)


def _override_db(db_session):
    def _gen():
        yield db_session
    return _gen


@pytest.fixture
def auth_client(db_session, monkeypatch):
    """TestClient with AUTH_ENABLED=true, backed by the test DB session."""

    monkeypatch.setattr(settings, "AUTH_ENABLED", True)
    monkeypatch.setattr(settings, "AUTH_BOOTSTRAP_ADMIN_PASSWORD", "BootStrap!Pass123")
    fastapi_app.dependency_overrides[get_db] = _override_db(db_session)
    login_limiter.reset()
    try:
        with TestClient(fastapi_app) as c:
            yield c
    finally:
        fastapi_app.dependency_overrides.pop(get_db, None)
        login_limiter.reset()


def _make_user(db, *, email="op@x.local", password="Str0ng!Pass123", role=ROLE_OPERATOR):
    u = User(email=email, hashed_password=hash_password(password), role=role, is_active=True)
    db.add(u)
    db.commit()
    db.refresh(u)
    return u, password


def _login(auth_client, email, password):
    return auth_client.post("/api/v1/auth/login", json={"email": email, "password": password})


def _token_of(auth_client, email, password):
    r = _login(auth_client, email, password)
    assert r.status_code == 200, r.text
    return r.json()["access_token"], r.json()["role"]


# --- Password hashing (SEC-02) ---------------------------------------------


def test_password_hash_and_verify_roundtrip():
    h = hash_password("S3cure!Pass")
    assert h.startswith("$2")
    assert verify_password("S3cure!Pass", h)
    assert not verify_password("wrong", h)


def test_long_password_over_72_bytes_is_supported():
    long = "x" * 200
    h = hash_password(long)
    assert verify_password(long, h)
    assert not verify_password("x" * 199 + "y", h)


# --- JWT --------------------------------------------------------------------


def test_jwt_roundtrip_and_role_claim():
    tok = create_access_token(user_id="u1", role=ROLE_ADMIN)
    claims = decode_token(tok)
    assert claims["sub"] == "u1" and claims["role"] == ROLE_ADMIN and claims["type"] == "access"


def test_tampered_jwt_is_rejected():
    tok = create_access_token(user_id="u1", role=ROLE_ADMIN)
    assert decode_token(tok[:-2] + "xx") is None


def test_role_hierarchy():
    assert role_at_least(ROLE_ADMIN, ROLE_OPERATOR)
    assert role_at_least(ROLE_OPERATOR, ROLE_VIEWER)
    assert not role_at_least(ROLE_VIEWER, ROLE_ADMIN)
    assert role_at_least(ROLE_ADMIN, ROLE_ADMIN)


# --- Login / rate limiting --------------------------------------------------


def test_bootstrap_admin_login(auth_client, db_session):
    from app.api.auth import bootstrap_admin

    bootstrap_admin(db_session)
    r = _login(auth_client, settings.AUTH_BOOTSTRAP_ADMIN_EMAIL, "BootStrap!Pass123")
    assert r.status_code == 200
    body = r.json()
    assert body["role"] == ROLE_ADMIN
    assert body["access_token"]


def test_login_invalid_credentials_rejected(auth_client, db_session):
    u, pw = _make_user(db_session, email="bad@x.local")
    r = _login(auth_client, "bad@x.local", "WrongPass!123")
    assert r.status_code == 401


def test_login_locks_after_max_attempts(auth_client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_LOGIN_MAX_ATTEMPTS", 3)
    login_limiter.reset()
    for _ in range(3):
        r = _login(auth_client, "lock@x.local", "WrongPass!123")
        assert r.status_code == 401
    r = _login(auth_client, "lock@x.local", "WrongPass!123")
    assert r.status_code == 429


def test_password_never_returned(auth_client, db_session):
    u, pw = _make_user(db_session, email="me@x.local", role=ROLE_ADMIN)
    token, _ = _token_of(auth_client, "me@x.local", pw)
    r = auth_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert "hashed_password" not in r.text
    assert pw not in r.text


# --- Endpoint authorization -------------------------------------------------


def test_unauthenticated_read_is_rejected(auth_client):
    r = auth_client.get("/api/v1/campaigns")
    assert r.status_code == 401


def test_viewer_cannot_create_campaign(auth_client, db_session):
    u, pw = _make_user(db_session, email="view@x.local", role=ROLE_VIEWER)
    token, _ = _token_of(auth_client, "view@x.local", pw)
    r = auth_client.post(
        "/api/v1/campaigns",
        json={"name": "x", "assessment_type": "combined"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 403


def test_operator_can_create_campaign(auth_client, db_session):
    u, pw = _make_user(db_session, email="op2@x.local", role=ROLE_OPERATOR)
    token, _ = _token_of(auth_client, "op2@x.local", pw)
    r = auth_client.post(
        "/api/v1/campaigns",
        json={"name": "operator-campaign", "assessment_type": "combined"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code in (200, 201), r.text


def test_operator_cannot_mutate_ai_config(auth_client, db_session):
    u, pw = _make_user(db_session, email="op3@x.local", role=ROLE_OPERATOR)
    token, _ = _token_of(auth_client, "op3@x.local", pw)
    r = auth_client.put(
        "/api/v1/ai/config/mode",
        json={"mode": "local"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 403


def test_admin_user_management(auth_client, db_session):
    u, pw = _make_user(db_session, email="root@x.local", role=ROLE_ADMIN)
    token, _ = _token_of(auth_client, "root@x.local", pw)
    r = auth_client.get("/api/v1/auth/users", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert any(x["role"] == ROLE_ADMIN for x in r.json())


def test_disabled_account_is_rejected(auth_client, db_session):
    u, pw = _make_user(db_session, email="off@x.local", role=ROLE_VIEWER)
    u.is_active = False
    db_session.commit()
    r = _login(auth_client, "off@x.local", pw)
    assert r.status_code == 401


# --- Security headers & docs gating (SEC-05, SEC-06) ------------------------


def test_security_headers_present(auth_client):
    r = auth_client.get("/api/v1/health")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert r.headers.get("Referrer-Policy") == "no-referrer"
    assert "default-src 'self'" in r.headers.get("Content-Security-Policy", "")


def test_docs_disabled_in_production(monkeypatch):
    from app.main import create_app

    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "AUTH_ENABLED", False)
    prod = create_app()
    paths = {getattr(r, "path", None) for r in prod.routes}
    assert "/docs" not in paths
    assert "/openapi.json" not in paths


# --- Auth disabled preserves legacy behavior --------------------------------


def test_auth_disabled_allows_open_access(client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "AUTH_ENABLED", False)
    r = client.get("/api/v1/campaigns")
    assert r.status_code == 200
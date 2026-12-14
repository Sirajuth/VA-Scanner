"""Regression tests for asset identifier validation.

An Asset must never be registered with an identifier that the scan pipeline
would refuse, and its stored identifier must be canonical (trimmed).
"""

from __future__ import annotations

from sqlalchemy import select

from app.models.asset import Asset


def _count(db) -> int:
    return len(list(db.scalars(select(Asset)).all()))


def _create(client, identifier: str, asset_type: str = "host", name: str = "asset"):
    return client.post(
        "/api/v1/assets",
        json={"name": name, "asset_type": asset_type, "identifier": identifier},
    )


def _asset_by_name(db, name: str) -> Asset | None:
    return db.scalars(select(Asset).where(Asset.name == name)).first()


# --- create: rejection -------------------------------------------------------

def test_create_rejects_leading_dash_identifier(client, db_session):
    before = _count(db_session)
    r = _create(client, "-rf")
    assert r.status_code == 422, r.text
    assert _count(db_session) == before


def test_create_rejects_shell_metacharacter_identifiers(client, db_session):
    before = _count(db_session)
    for identifier in (
        "10.0.0.5;id",
        "10.0.0.5|id",
        "10.0.0.5$(id)",
        "`id`.example.com",
        "10.0.0.5&whoami",
    ):
        r = _create(client, identifier)
        assert r.status_code == 422, f"{identifier!r} was accepted: {r.text}"
    assert _count(db_session) == before


def test_create_rejects_whitespace_inside_identifier(client, db_session):
    before = _count(db_session)
    r = _create(client, "10.0.0.5 10.0.0.6")
    assert r.status_code == 422, r.text
    assert _count(db_session) == before


# --- create: acceptance + normalisation --------------------------------------

def test_create_trims_surrounding_whitespace(client, db_session):
    r = _create(client, "  10.9.9.9  ", name="trimmed")
    assert r.status_code == 201, r.text
    asset = _asset_by_name(db_session, "trimmed")
    assert asset is not None
    assert asset.identifier == "10.9.9.9"


def test_create_accepts_supported_identifier_formats(client):
    cases = [
        ("10.0.0.7", "host"),
        ("10.0.0.0/24", "network"),
        ("10.0.1.0/24", "ip_range"),
        ("api.example.com", "domain"),
        ("https://app.example.com/login", "web_application"),
    ]
    for identifier, asset_type in cases:
        r = _create(client, identifier, asset_type=asset_type, name=f"{asset_type}-ok")
        assert r.status_code == 201, f"{asset_type} {identifier!r}: {r.text}"
        assert r.json()["identifier"] == identifier


def test_create_rejects_identifier_mismatched_with_type(client, db_session):
    before = _count(db_session)
    r = _create(client, "10.0.0.8", asset_type="domain")
    assert r.status_code == 422, r.text
    assert _count(db_session) == before


# --- update ------------------------------------------------------------------

def _seed(client, identifier: str = "10.0.0.10", asset_type: str = "host") -> dict:
    r = _create(client, identifier, asset_type=asset_type, name=f"seed-{identifier}")
    assert r.status_code == 201, r.text
    return r.json()


def test_update_rejects_invalid_identifier(client, db_session):
    asset = _seed(client)
    r = client.put(f"/api/v1/assets/{asset['id']}", json={"identifier": "-rf"})
    assert r.status_code == 422, r.text
    db_session.expire_all()
    stored = db_session.get(Asset, asset["id"])
    assert stored.identifier == "10.0.0.10"


def test_update_rejects_type_change_that_invalidates_identifier(client, db_session):
    asset = _seed(client)
    r = client.put(f"/api/v1/assets/{asset['id']}", json={"asset_type": "domain"})
    assert r.status_code == 422, r.text
    db_session.expire_all()
    stored = db_session.get(Asset, asset["id"])
    assert stored.asset_type == "host"


def test_update_accepts_valid_identifier_and_trims(client, db_session):
    asset = _seed(client)
    r = client.put(f"/api/v1/assets/{asset['id']}", json={"identifier": "  10.0.0.11 "})
    assert r.status_code == 200, r.text
    assert r.json()["identifier"] == "10.0.0.11"
    db_session.expire_all()
    assert db_session.get(Asset, asset["id"]).identifier == "10.0.0.11"
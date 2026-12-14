"""Migration database safety: one URL source, honored overrides, primary guard."""

from __future__ import annotations

import os
import re
import subprocess
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from migrations.db_safety import (
    MigrationUrlError,
    UnsafeMigrationError,
    database_name,
    guard_destructive,
    is_primary,
    is_test_database,
    resolve_url,
    unsupported_overrides,
)

BACKEND = Path(__file__).resolve().parents[1]
PG = "postgresql+psycopg2://va_scanner:va_scanner_dev@127.0.0.1:5432"
PRIMARY = f"{PG}/va_scanner"


# --- one explicit URL configuration ---------------------------------------


def test_database_url_is_the_supported_override():
    assert resolve_url(PRIMARY, environ={"DATABASE_URL": PRIMARY}) == PRIMARY


@pytest.mark.parametrize("name", ["VA_DATABASE_URL", "POSTGRES_DATABASE_URL", "ALEMBIC_DATABASE_URL"])
def test_look_alike_override_is_rejected_not_ignored(name):
    env = {"DATABASE_URL": PRIMARY, name: f"{PG}/va_scanner_test"}
    assert list(unsupported_overrides(env)) == [name]
    with pytest.raises(MigrationUrlError) as exc:
        resolve_url(PRIMARY, environ=env)
    assert name in str(exc.value)
    assert "DATABASE_URL" in str(exc.value)


def test_unrelated_env_vars_are_fine():
    env = {"DATABASE_URL": PRIMARY, "DATABASE_POOL_SIZE": "5", "REDIS_URL": "redis://r"}
    assert list(unsupported_overrides(env)) == []
    assert resolve_url(PRIMARY, environ=env) == PRIMARY


# --- identity / guard ------------------------------------------------------


def test_database_identity():
    assert database_name(PRIMARY) == "va_scanner"
    assert is_primary(PRIMARY)
    assert not is_test_database(PRIMARY)
    assert is_test_database(f"{PG}/va_scanner_test")
    assert is_test_database(f"{PG}/va_mig_guard_test")


@pytest.mark.parametrize("operation", ["downgrade", "drop"])
def test_guard_refuses_destructive_on_primary(operation):
    with pytest.raises(UnsafeMigrationError) as exc:
        guard_destructive(PRIMARY, operation)
    assert "primary" in str(exc.value).lower()


def test_guard_fails_closed_when_identity_unknown():
    with pytest.raises(UnsafeMigrationError):
        guard_destructive("postgresql+psycopg2://u:p@host:5432/", "downgrade")


def test_guard_allows_test_database():
    guard_destructive(f"{PG}/va_scanner_test", "downgrade")


# --- integration: Alembic really selects the test URL ---------------------


def _query(sql: str, db: str = "postgres") -> str:
    """Run one statement with autocommit (so CREATE/DROP DATABASE work)."""

    engine = create_engine(
        f"postgresql+psycopg2://va_scanner:va_scanner_dev@127.0.0.1:5432/{db}",
        isolation_level="AUTOCOMMIT",
    )
    try:
        with engine.connect() as conn:
            result = conn.execute(text(sql))
            if result.returns_rows:
                row = result.first()
                return "" if row is None or row[0] is None else str(row[0])
            return ""
    finally:
        engine.dispose()


def _alembic(*args: str, database_url: str, extra_env: dict | None = None):
    extra = dict(extra_env or {})
    # Do not inherit a look-alike variable from the outer shell.
    env = {
        name: value
        for name, value in os.environ.items()
        if name == "DATABASE_URL"
        or not re.match(r"^(?:VA_|POSTGRES_|ALEMBIC_)?DATABASE_URL$", name)
    }
    env.update({"DATABASE_URL": database_url, "PYTHONPATH": str(BACKEND), **extra})
    return subprocess.run(
        [str(BACKEND / ".venv/bin/alembic"), *args],
        cwd=BACKEND,
        capture_output=True,
        text=True,
        env=env,
    )


@pytest.fixture
def disposable_db():
    name = f"va_mig_test_{uuid.uuid4().hex[:8]}"
    _query(f'CREATE DATABASE "{name}"')
    try:
        yield name
    finally:
        _query(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


def _primary_revision() -> str:
    return _query("select version_num from alembic_version", db="va_scanner")


def test_alembic_uses_the_intended_test_database(disposable_db):
    url = f"{PG}/{disposable_db}"
    primary_before = _primary_revision()
    result = _alembic("upgrade", "head", database_url=url)
    assert result.returncode == 0, result.stderr
    # The migration landed in the disposable DB...
    assert _query("select version_num from alembic_version", db=disposable_db)
    assert _query("select to_regclass('finding_detections')", db=disposable_db) == "finding_detections"
    # ...and the primary database was not touched.
    assert _primary_revision() == primary_before


def test_alembic_rejects_look_alike_override(disposable_db):
    url = f"{PG}/{disposable_db}"
    assert _alembic("upgrade", "head", database_url=url).returncode == 0
    head_before = _query("select version_num from alembic_version", db=disposable_db)
    result = _alembic(
        "downgrade", "-1", database_url=url, extra_env={"VA_DATABASE_URL": PRIMARY}
    )
    assert result.returncode != 0
    assert "VA_DATABASE_URL" in (result.stderr + result.stdout)
    # Nothing was downgraded.
    assert _query("select version_num from alembic_version", db=disposable_db) == head_before


def test_alembic_guard_blocks_downgrade_on_primary():
    primary_before = _primary_revision()
    result = _alembic("downgrade", "-1", database_url=PRIMARY)
    combined = result.stderr + result.stdout
    assert result.returncode != 0
    assert "primary" in combined.lower()
    assert _primary_revision() == primary_before


def test_alembic_downgrade_allowed_on_test_database(disposable_db):
    url = f"{PG}/{disposable_db}"
    assert _alembic("upgrade", "head", database_url=url).returncode == 0
    head_before = _query("select version_num from alembic_version", db=disposable_db)
    result = _alembic("downgrade", "-1", database_url=url)
    assert result.returncode == 0, result.stderr
    after = _query("select version_num from alembic_version", db=disposable_db)
    # Exactly one revision was rolled back, and it is not the head any more.
    assert after and after != head_before


def test_alembic_downgrade_on_empty_test_database_is_a_noop_not_a_bypass(disposable_db):
    """Regression: a brand-new, unmigrated test DB used to let a downgrade run
    against whatever the configured URL resolved to."""

    primary_before = _primary_revision()
    result = _alembic("downgrade", "-1", database_url=f"{PG}/{disposable_db}")
    # Nothing to downgrade: the revision must not change anywhere.
    assert _query("select to_regclass('alembic_version')", db=disposable_db) == ""
    assert _primary_revision() == primary_before
    assert result.returncode != 0
    assert "didn't produce 1 migrations" in (result.stderr + result.stdout)

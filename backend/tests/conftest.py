"""Test configuration: make the application importable and isolate artifacts."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# Never touch the real artifact volume during tests.
os.environ.setdefault("ARTIFACT_DIR", "/tmp/va-scanner-test-artifacts")

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from app.db.session import get_db
from app.models.base import Base
import app.models  # noqa: F401 — register all tables on Base.metadata

TEST_DB_URL = "postgresql+psycopg2://va_scanner:va_scanner_dev@127.0.0.1:5432/va_scanner_test"


@pytest.fixture(scope="session")
def _test_engine():
    """Create a clean schema in the dedicated test database once per session."""
    engine = create_engine(TEST_DB_URL, pool_pre_ping=True)
    # Start from a truly clean slate to avoid stale tables/indexes from prior runs.
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def db_session(_test_engine):
    """Per-test isolated session; each test runs inside a rollback transaction.

    Code under test may call ``session.commit()``; a SAVEPOINT is restarted
    whenever it is released so the outer transaction stays intact and is rolled
    back at teardown, leaving no rows behind between tests.
    """
    connection = _test_engine.connect()
    outer = connection.begin()
    Session = sessionmaker(bind=connection, autoflush=False, autocommit=False)
    session = Session()
    nested = connection.begin_nested()

    def _restart_savepoint(dbapi_connection, transaction_record):
        nonlocal nested
        if transaction_record.nested and not transaction_record._parent.nested:
            nested = connection.begin_nested()

    event.listen(session, "after_transaction_end", _restart_savepoint)

    try:
        yield session
    finally:
        event.remove(session, "after_transaction_end", _restart_savepoint)
        session.close()
        try:
            nested.rollback()
        except Exception:
            pass
        outer.rollback()
        connection.close()


@pytest.fixture
def client(db_session):
    """FastAPI TestClient backed by the isolated test session.

    Overrides the ``get_db`` dependency so route handlers read the same
    savepoint-managed transaction that the test seeds, keeping API tests hermetic
    and rolled back at teardown.
    """
    from fastapi.testclient import TestClient

    from app.main import app as fastapi_app

    def _override_get_db():
        yield db_session

    fastapi_app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(fastapi_app) as c:
            yield c
    finally:
        fastapi_app.dependency_overrides.pop(get_db, None)

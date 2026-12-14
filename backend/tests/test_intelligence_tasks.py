"""Regression tests for the intelligence worker tasks.

``sync_nvd_task`` referenced ``settings`` without importing it, raising
``NameError`` on every attempt and producing an endless retry loop. These tests
pin the import and the success path so the same defect cannot return.
"""

import pytest

from app.config import settings
from app.services.intelligence_providers import ProviderResult


class _FakeProvider:
    """Canned provider result; no network calls."""

    def __init__(self, *args, **kwargs):
        self.api_key = kwargs.get("api_key")

    def fetch_incremental(self, *, last_mod_start=None, max_results=2000):
        return ProviderResult(
            provider="nvd",
            records_fetched=0,
            records_inserted=0,
            records_updated=0,
            errors=[],
            last_checkpoint=None,
        )


class _TestSessionAdapter:
    """Expose the test session but never close it.

    The worker closes the session it opens; closing the savepoint-managed test
    session would break the surrounding test transaction.
    """

    def __init__(self, session):
        self._session = session

    def __getattr__(self, name):
        return getattr(self._session, name)

    def close(self):
        pass


def _run_task(incremental=True):
    """Invoke the bound Celery task against its underlying function."""
    import app.workers.intelligence_tasks as tasks

    obj = tasks.sync_nvd_task
    if hasattr(obj, "run") and callable(getattr(obj, "run")):
        # ``obj.run`` is already bound to the task instance; do not pass self.
        return obj.run(incremental=incremental)
    return obj(incremental=incremental)


def test_worker_module_imports_settings():
    """The module-level name ``settings`` must resolve to the real object."""
    import app.workers.intelligence_tasks as tasks

    assert tasks.settings is settings


def test_sync_nvd_task_completes_without_nameerror(db_session, monkeypatch):
    import app.workers.intelligence_tasks as tasks

    monkeypatch.setattr(tasks, "NvdProvider", _FakeProvider)

    result = _run_task(incremental=True)

    assert result["status"] == "completed", result
    assert result["records_fetched"] == 0, result


def test_sync_nvd_task_records_completion(db_session, monkeypatch):
    import app.workers.intelligence_tasks as tasks
    from app.models.intelligence import IntelligenceSyncHistory
    from app.services import intelligence_service as svc

    # The worker opens its own SessionLocal(); point it at the test session so
    # the sync history row it writes is the one asserted here.
    def _session_factory():
        return _TestSessionAdapter(db_session)

    monkeypatch.setattr(tasks, "SessionLocal", _session_factory)

    monkeypatch.setattr(tasks, "NvdProvider", _FakeProvider)
    result = _run_task(incremental=True)

    assert result["status"] == "completed", result
    row = db_session.query(IntelligenceSyncHistory).filter_by(provider="nvd").one()
    assert row.status == "completed", row.status
    assert row.completed_at is not None
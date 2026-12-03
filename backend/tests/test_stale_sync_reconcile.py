"""Tests for stale intelligence sync reconciliation."""

from datetime import datetime, timedelta, timezone

from app.models.intelligence import IntelligenceSyncHistory
from app.services.intelligence_service import (
    fail_stale_syncs,
    is_sync_running,
    utcnow,
)


def _seed_running(db, provider, *, age_seconds):
    rec = IntelligenceSyncHistory(
        provider=provider,
        sync_type="incremental",
        started_at=utcnow() - timedelta(seconds=age_seconds),
        status="running",
    )
    db.add(rec)
    db.commit()
    return rec


def test_stale_sync_reconciled(db_session):
    rec = _seed_running(db_session, "nvd", age_seconds=3600)
    assert is_sync_running(db_session, "nvd") is True

    reconciled = fail_stale_syncs(db_session, provider="nvd", max_age_seconds=1800)
    assert reconciled == 1
    assert is_sync_running(db_session, "nvd") is False
    db_session.refresh(rec)
    assert rec.status == "failed"
    assert rec.completed_at is not None
    assert "Reconciled as failed" in rec.error_summary


def test_recent_running_sync_not_reconciled(db_session):
    """An actively-running sync must NOT be marked failed."""
    rec = _seed_running(db_session, "kev", age_seconds=10)
    reconciled = fail_stale_syncs(db_session, provider="kev", max_age_seconds=1800)
    assert reconciled == 0
    assert is_sync_running(db_session, "kev") is True
    db_session.refresh(rec)
    assert rec.status == "running"


def test_reconcile_is_provider_scoped(db_session):
    stale_nvd = _seed_running(db_session, "nvd", age_seconds=3600)
    stale_kev = _seed_running(db_session, "kev", age_seconds=3600)

    reconciled = fail_stale_syncs(db_session, provider="nvd", max_age_seconds=1800)
    assert reconciled == 1
    db_session.refresh(stale_nvd)
    db_session.refresh(stale_kev)
    assert stale_nvd.status == "failed"
    assert stale_kev.status == "running"  # untouched


def test_overlap_guard_cleared_after_reconcile(db_session):
    _seed_running(db_session, "epss", age_seconds=3600)
    assert is_sync_running(db_session, "epss") is True
    fail_stale_syncs(db_session, provider="epss", max_age_seconds=1800)
    assert is_sync_running(db_session, "epss") is False
"""Admission control: global/per-scanner limits, atomic reservation, no leaks.

The scan_jobs row is the reservation. A job holds a slot from QUEUED until it
is terminal, so these tests exercise the real lifecycle transitions rather
than an in-memory counter.
"""

from __future__ import annotations

import uuid

import pytest

from app.config import settings
from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.models.scan import ScanJob, ScanJobStatus
from app.services import admission_service
from app.services.dispatch_service import dispatch_job
from app.services.queue_service import (
    create_job,
    mark_queued,
    transition_job,
)


class _FakeBroker:
    """Minimal Celery stand-in that records submitted task ids."""

    def __init__(self, fail: bool = False):
        self.fail = fail
        self.sent: list[str] = []

    def send_task(self, name, kwargs=None, task_id=None, queue=None):
        if self.fail:
            raise RuntimeError("broker unavailable")
        self.sent.append(task_id)
        return type("Result", (), {"id": task_id})()


@pytest.fixture
def target(db_session):
    # ``draft`` keeps refresh_campaign_progress from rewriting campaign status
    # (which is what a real pre-run campaign looks like).
    campaign = AssessmentCampaign(
        name=f"adm-{uuid.uuid4().hex[:8]}", assessment_type="combined", status="draft"
    )
    db_session.add(campaign)
    db_session.flush()
    row = CampaignTarget(
        campaign_id=campaign.id, title="t", target="192.0.2.10", position=0
    )
    db_session.add(row)
    db_session.commit()
    db_session.refresh(row)
    return row


def _authorized_job(db_session, target, scanner="nuclei"):
    job = create_job(
        db_session,
        campaign_target_id=target.id,
        scanner_type=scanner,
        profile="quick",
    )
    job.authorization_acknowledged = True
    db_session.commit()
    return job


def _hold(db_session, target, scanner, *, status=ScanJobStatus.RUNNING):
    """Create a job that already holds a slot in the given status."""
    job = _authorized_job(db_session, target, scanner)
    mark_queued(db_session, job.id, f"scan-job-{job.id}")
    if status == ScanJobStatus.RUNNING:
        transition_job(db_session, job.id, ScanJobStatus.RUNNING)
    db_session.refresh(job)
    return job


def test_limits_come_from_settings():
    assert admission_service.global_limit() == int(settings.MAX_ACTIVE_TARGETS)
    assert admission_service.scanner_limit("nmap") == settings.NMAP_WORKER_CONCURRENCY
    assert admission_service.scanner_limit("nuclei") == settings.NUCLEI_WORKER_CONCURRENCY
    assert admission_service.scanner_limit("zap") == settings.ZAP_WORKER_CONCURRENCY
    # Unknown scanners never get more than one slot.
    assert admission_service.scanner_limit("safe_test") == 1


def test_global_limit_blocks_ninth_style_extra_job(db_session, target, monkeypatch):
    monkeypatch.setattr(settings, "MAX_ACTIVE_TARGETS", 2)
    _hold(db_session, target, "nmap")
    _hold(db_session, target, "zap")

    pending = _authorized_job(db_session, target, "nuclei")
    assert admission_service.reserve_slot(db_session, pending) is False
    assert pending.status == ScanJobStatus.PENDING


def test_per_scanner_limit_blocks_second_nuclei_but_allows_zap(
    db_session, target, monkeypatch
):
    monkeypatch.setattr(settings, "MAX_ACTIVE_TARGETS", 2)
    _hold(db_session, target, "nuclei")

    second_nuclei = _authorized_job(db_session, target, "nuclei")
    assert admission_service.reserve_slot(db_session, second_nuclei) is False

    zap = _authorized_job(db_session, target, "zap")
    assert admission_service.reserve_slot(db_session, zap) is True
    db_session.commit()
    assert zap.status == ScanJobStatus.QUEUED


def test_nuclei_and_zap_may_run_together(db_session, target, monkeypatch):
    """Different engines are not serialized: one of each fits under the limit."""
    monkeypatch.setattr(settings, "MAX_ACTIVE_TARGETS", 2)
    _hold(db_session, target, "nuclei", status=ScanJobStatus.RUNNING)

    zap = _authorized_job(db_session, target, "zap")
    assert admission_service.reserve_slot(db_session, zap) is True


def test_mark_queued_holds_slot_and_duplicate_dispatch_is_noop(db_session, target):
    job = _authorized_job(db_session, target)
    broker = _FakeBroker()
    assert dispatch_job(db_session, job, celery_app=broker) is True
    assert len(broker.sent) == 1

    # Second dispatch of the same job must not resend the task.
    db_session.refresh(job)
    assert dispatch_job(db_session, job, celery_app=broker) is False
    assert len(broker.sent) == 1


def test_broker_failure_keeps_slot_reserved(db_session, target, monkeypatch):
    monkeypatch.setattr(settings, "MAX_ACTIVE_TARGETS", 1)
    job = _authorized_job(db_session, target)
    assert dispatch_job(db_session, job, celery_app=_FakeBroker(fail=True)) is False
    db_session.refresh(job)

    # Slot stays held (job remains QUEUED) so another job cannot jump in.
    assert job.status == ScanJobStatus.QUEUED
    other = _authorized_job(db_session, target, "zap")
    assert admission_service.reserve_slot(db_session, other) is False


def test_terminal_transition_releases_slot(db_session, target, monkeypatch):
    monkeypatch.setattr(settings, "MAX_ACTIVE_TARGETS", 1)
    running = _hold(db_session, target, "nuclei")

    blocked = _authorized_job(db_session, target, "zap")
    assert admission_service.reserve_slot(db_session, blocked) is False

    transition_job(db_session, running.id, ScanJobStatus.COMPLETED)
    assert admission_service.reserve_slot(db_session, blocked) is True


def test_cancellation_releases_slot(db_session, target, monkeypatch):
    from app.services.queue_service import request_cancellation

    monkeypatch.setattr(settings, "MAX_ACTIVE_TARGETS", 1)
    queued = _hold(db_session, target, "nuclei", status=ScanJobStatus.QUEUED)

    blocked = _authorized_job(db_session, target, "zap")
    assert admission_service.reserve_slot(db_session, blocked) is False

    request_cancellation(db_session, queued.id)
    assert admission_service.reserve_slot(db_session, blocked) is True


def test_stale_running_job_requeue_does_not_leak_or_double(db_session, target, monkeypatch):
    from datetime import timedelta
    from app.services.queue_service import reconcile_stale_jobs, utcnow

    monkeypatch.setattr(settings, "MAX_ACTIVE_TARGETS", 1)
    running = _hold(db_session, target, "nuclei")
    running.updated_at = utcnow() - timedelta(hours=2)
    db_session.commit()

    requeued, failed = reconcile_stale_jobs(db_session, stale_after_seconds=300)
    assert (requeued, failed) == (1, 0)
    db_session.refresh(running)
    assert running.status == ScanJobStatus.QUEUED

    # The requeued job still holds its slot: no second job may be admitted.
    other = _authorized_job(db_session, target, "zap")
    assert admission_service.reserve_slot(db_session, other) is False


def test_dispatcher_respects_limits(db_session, target, monkeypatch):
    """dispatch_queued_jobs_task admits at most the configured limits."""
    from app.workers import scan_tasks

    monkeypatch.setattr(settings, "MAX_ACTIVE_TARGETS", 2)
    jobs = [_authorized_job(db_session, target, s) for s in ("nmap", "nuclei", "zap")]
    for job in jobs:
        job.dispatch_state = "pending_dispatch"
    db_session.commit()

    broker = _FakeBroker()
    monkeypatch.setattr(scan_tasks, "SessionLocal", lambda: _SessionAdapter(db_session))
    monkeypatch.setattr(
        "app.workers.celery_app.app", broker
    )
    result = scan_tasks.dispatch_queued_jobs_task()
    assert result["submitted"] == 2
    assert result["waiting"] == 1


class _SessionAdapter:
    """Expose the test session without closing the savepoint transaction."""

    def __init__(self, session):
        self._session = session

    def __getattr__(self, name):
        return getattr(self._session, name)

    def close(self):
        pass


def test_dispatcher_retries_reserved_unsent_job(db_session, target, monkeypatch):
    """A QUEUED job whose Celery send was never accepted ("local") must be
    retried by the dispatcher, not stranded forever while capacity is free."""
    from app.workers import scan_tasks

    monkeypatch.setattr(settings, "MAX_ACTIVE_TARGETS", 2)
    job = _authorized_job(db_session, target, "nuclei")
    mark_queued(db_session, job.id, "")  # QUEUED but no task accepted
    job.dispatch_state = "local"
    db_session.commit()

    broker = _FakeBroker()
    monkeypatch.setattr(scan_tasks, "SessionLocal", lambda: _SessionAdapter(db_session))
    monkeypatch.setattr("app.workers.celery_app.app", broker)

    result = scan_tasks.dispatch_queued_jobs_task()
    assert result["submitted"] == 1
    assert len(broker.sent) == 1
    db_session.refresh(job)
    assert job.dispatch_state == "dispatched"

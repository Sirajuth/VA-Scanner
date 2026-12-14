"""Phase 9 — reporting subsystem test suite.

Covers: report creation/versioning/snapshot immutability, filtered statistics,
target/scan completion status, CSV/XLSX/PDF/DOCX export integrity and structure,
formula-injection neutralization, HTML/XML escaping, path-traversal & artifact
isolation, download authorization, bounded preview, and Celery queue routing.

Tests run against the disposable ``va_scanner_test`` database via the ``db_session``
and ``client`` fixtures. Artifact storage is redirected to a temp dir by
``conftest`` (``ARTIFACT_DIR``).
"""

from __future__ import annotations

import csv
import io
import json
import os
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

from app.config import settings
from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.models.finding import Finding, VulnerabilityReference
from app.models.intelligence import FindingEnrichment
from app.models.report import (
    Report,
    ReportArtifact,
    ReportFormat,
    ReportStatus,
    ReportType,
)
from app.models.scan import ScanJob
from app.services.reporting import service, storage
from app.services.reporting.export_tabular import neutralize_cell, render_csv, render_xlsx
from app.services.reporting.render import generate_report, _deserialize_snapshot
from app.services.reporting.snapshot import build_snapshot


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _make_campaign(db, *, status="completed", name=None):
    campaign = AssessmentCampaign(
        name=name or f"camp-{uuid4()}", assessment_type="combined", status=status
    )
    db.add(campaign)
    db.flush()
    return campaign


def _make_target(db, campaign, *, title="host", target="10.0.0.5", status="completed"):
    t = CampaignTarget(campaign_id=campaign.id, title=title, target=target, status=status)
    db.add(t)
    db.flush()
    return t


def _make_finding(
    db,
    campaign,
    target=None,
    *,
    title="SQL Injection",
    severity="high",
    source="nuclei",
    cve=None,
    asset="10.0.0.5",
    port=80,
    verification="unverified",
):
    f = Finding(
        campaign_id=campaign.id,
        campaign_target_id=target.id if target else None,
        title=title,
        description="A description",
        severity=severity,
        detection_source=source,
        cve_id=cve,
        affected_asset=asset,
        port=port,
        protocol="tcp",
        url="http://10.0.0.5/login",
        verification_status=verification,
        first_detected=datetime(2026, 1, 1, tzinfo=timezone.utc),
        last_detected=datetime(2026, 1, 2, tzinfo=timezone.utc),
    )
    db.add(f)
    db.flush()
    return f


def _seed_campaign_with_findings(db, n=3):
    campaign = _make_campaign(db)
    target = _make_target(db, campaign)
    for i in range(n):
        _make_finding(db, campaign, target, title=f"Finding {i}", severity=["critical", "high", "medium"][i % 3])
    db.commit()
    return campaign, target


@pytest.fixture(autouse=True)
def _isolated_report_storage(tmp_path, monkeypatch):
    """Redirect artifact storage to a per-test temp dir for full isolation.

    ``artifact_store.artifact_root`` and the reporting ``storage`` module both
    read ``settings.ARTIFACT_DIR`` at call time, so patching it here keeps each
    test's snapshots/artifacts separate and disposable.
    """

    monkeypatch.setattr(settings, "ARTIFACT_DIR", str(tmp_path / "artifacts"))
    yield


def _completed_report(db, formats, n=3):
    campaign, _ = _seed_campaign_with_findings(db, n=n)
    report = service.create_report(
        db, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=formats,
    )
    generate_report(db, report.id)
    db.refresh(report)
    return report


# --------------------------------------------------------------------------- #
# A. Data & snapshot tests
# --------------------------------------------------------------------------- #


def test_create_report_for_valid_campaign(db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    report = service.create_report(
        db_session,
        campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT,
        formats=[ReportFormat.PDF],
    )
    assert report.id is not None
    assert report.status == ReportStatus.QUEUED
    assert report.version == 1
    assert report.format == ReportFormat.PDF
    assert service.requested_formats(report) == [ReportFormat.PDF]
    assert storage.file_exists(report.snapshot_path)
    assert report.snapshot_checksum


def test_create_report_invalid_campaign_rejected(db_session):
    with pytest.raises(service.ReportError):
        service.create_report(
            db_session,
            campaign_id=uuid4(),
            report_type=ReportType.CAMPAIGN_ASSESSMENT,
            formats=[ReportFormat.PDF],
        )


def test_create_report_invalid_format_rejected(db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    with pytest.raises(service.ReportError):
        service.create_report(
            db_session,
            campaign_id=campaign.id,
            report_type=ReportType.CAMPAIGN_ASSESSMENT,
            formats=["exe"],
        )


def test_create_report_invalid_type_rejected(db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    with pytest.raises(service.ReportError):
        service.create_report(
            db_session,
            campaign_id=campaign.id,
            report_type="bogus",
            formats=[ReportFormat.PDF],
        )


def test_empty_campaign_handled(db_session):
    campaign = _make_campaign(db_session)
    db_session.commit()
    report = service.create_report(
        db_session,
        campaign_id=campaign.id,
        report_type=ReportType.EXECUTIVE,
        formats=[ReportFormat.PDF],
    )
    snapshot = _deserialize_snapshot(storage.read_bytes(report.snapshot_path).decode("utf-8"))
    assert snapshot.findings == []
    assert snapshot.statistics["total_findings"] == 0
    assert snapshot.targets == []


def test_snapshot_constructs_correctly(db_session):
    campaign, target = _seed_campaign_with_findings(db_session, n=3)
    snapshot = build_snapshot(
        db_session,
        report_type=ReportType.CAMPAIGN_ASSESSMENT,
        campaign_id=campaign.id,
        filters={},
    )
    assert snapshot.campaign["id"] == str(campaign.id)
    assert len(snapshot.findings) == 3
    assert len(snapshot.targets) == 1
    assert snapshot.statistics["total_findings"] == 3


def test_snapshot_immutable_after_source_change(db_session):
    campaign, target = _seed_campaign_with_findings(db_session, n=2)
    report = service.create_report(
        db_session,
        campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT,
        formats=[ReportFormat.CSV],
    )
    original = storage.read_bytes(report.snapshot_path)

    for f in db_session.query(Finding).filter(Finding.campaign_id == campaign.id):
        f.title = "MUTATED TITLE"
        f.severity = "informational"
    db_session.commit()

    assert storage.read_bytes(report.snapshot_path) == original
    snapshot = _deserialize_snapshot(original.decode("utf-8"))
    assert all("MUTATED" not in f.title for f in snapshot.findings)


def test_report_versioning_increments(db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    r1 = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    r2 = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    assert r1.version == 1
    assert r2.version == 2


def test_versions_independent_per_type(db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    r1 = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    r2 = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.EXECUTIVE, formats=[ReportFormat.PDF],
    )
    assert r1.version == 1 and r2.version == 1


def test_accuracy_of_target_scan_status(db_session):
    campaign = _make_campaign(db_session, status="completed")
    t_ok = _make_target(db_session, campaign, title="ok", status="completed")
    t_fail = _make_target(db_session, campaign, title="fail", status="failed")
    t_run = _make_target(db_session, campaign, title="run", status="running")
    db_session.add(ScanJob(campaign_target_id=t_ok.id, scanner_type="nmap", status="completed"))
    db_session.add(ScanJob(campaign_target_id=t_fail.id, scanner_type="nmap", status="failed"))
    db_session.commit()

    snapshot = build_snapshot(
        db_session, report_type=ReportType.CAMPAIGN_ASSESSMENT,
        campaign_id=campaign.id, filters={},
    )
    camp = snapshot.campaign
    assert camp["target_completed"] == 1
    assert camp["target_failed"] == 1
    assert camp["target_incomplete"] == 1


def test_filtered_statistics_use_filtered_snapshot(db_session):
    campaign, target = _seed_campaign_with_findings(db_session, n=3)
    snapshot = build_snapshot(
        db_session, report_type=ReportType.TECHNICAL,
        campaign_id=campaign.id, filters={"severity": "critical"},
    )
    critical_count = sum(1 for f in snapshot.findings if f.severity == "critical")
    assert snapshot.statistics["total_findings"] == critical_count
    assert snapshot.statistics["severity_counts"]["high"] == 0


def test_snapshot_respects_max_findings(db_session, monkeypatch):
    monkeypatch.setattr(settings, "REPORT_MAX_FINDINGS", 2)
    campaign, target = _seed_campaign_with_findings(db_session, n=5)
    snapshot = build_snapshot(
        db_session, report_type=ReportType.CAMPAIGN_ASSESSMENT,
        campaign_id=campaign.id, filters={},
    )
    assert len(snapshot.findings) == 2
    assert snapshot.truncated is True


# --------------------------------------------------------------------------- #
# B. Export tests
# --------------------------------------------------------------------------- #


def test_pdf_generation_integrity(db_session):
    report = _completed_report(db_session, [ReportFormat.PDF])
    assert report.status == ReportStatus.COMPLETED
    art = service.get_artifact(db_session, report.id, ReportFormat.PDF)
    assert art is not None
    data = storage.read_bytes(art.file_path)
    assert data[:4] == b"%PDF"
    assert art.size_bytes == len(data)
    assert art.checksum == storage.sha256_file(art.file_path)


def test_docx_generation_integrity(db_session):
    report = _completed_report(db_session, [ReportFormat.DOCX])
    art = service.get_artifact(db_session, report.id, ReportFormat.DOCX)
    data = storage.read_bytes(art.file_path)
    assert data[:2] == b"PK"
    assert art.content_type.endswith("wordprocessingml.document")


def test_csv_columns_and_rows(db_session):
    report = _completed_report(db_session, [ReportFormat.CSV])
    art = service.get_artifact(db_session, report.id, ReportFormat.CSV)
    raw = storage.read_bytes(art.file_path)
    assert raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0][0] == "Title"
    assert "Severity" in rows[0]
    assert len(rows) == 1 + 3


def test_xlsx_worksheet_structure(db_session):
    report = _completed_report(db_session, [ReportFormat.XLSX])
    art = service.get_artifact(db_session, report.id, ReportFormat.XLSX)
    from openpyxl import load_workbook

    wb = load_workbook(io.BytesIO(storage.read_bytes(art.file_path)))
    assert "Findings" in wb.sheetnames
    assert "Executive Summary" in wb.sheetnames
    assert "Severity Summary" in wb.sheetnames
    ws = wb["Findings"]
    assert ws.freeze_panes == "A2"
    assert ws.cell(row=1, column=1).value == "Title"


def test_severity_counts_correct():
    from app.services.reporting.snapshot import ReportSnapshot, SnapshotFinding

    findings = [
        SnapshotFinding(id=str(uuid4()), title="a", severity="critical", detection_source="n", verification_status="unverified"),
        SnapshotFinding(id=str(uuid4()), title="b", severity="critical", detection_source="n", verification_status="unverified"),
        SnapshotFinding(id=str(uuid4()), title="c", severity="low", detection_source="n", verification_status="unverified"),
    ]
    snap = ReportSnapshot(
        generated_at="2026-01-01T00:00:00+00:00", report_type="campaign_assessment",
        filters={}, campaign=None, targets=[], findings=findings,
        statistics={"severity_counts": {"critical": 2, "high": 0, "medium": 0, "low": 1, "informational": 0},
                    "total_findings": 3, "actionable_findings": 3, "by_detection_source": {}, "by_asset": {}, "truncated": False},
        max_findings=2000,
    )
    data = render_csv(snap)
    text = data.decode("utf-8-sig")
    assert text.count("critical") == 2


def test_date_formatting_in_csv(db_session):
    report = _completed_report(db_session, [ReportFormat.CSV])
    art = service.get_artifact(db_session, report.id, ReportFormat.CSV)
    text = storage.read_bytes(art.file_path).decode("utf-8-sig")
    rows = list(csv.DictReader(io.StringIO(text)))
    assert rows[0]["First Detected"].startswith("2026-01-0")


def test_unicode_handling(db_session):
    campaign = _make_campaign(db_session)
    target = _make_target(db_session, campaign)
    _make_finding(db_session, campaign, target, title="Vuln\u00e9rabilit\u00e9 \u65e5\u672c\u8a9e - \u00fcn\u00efc\u00f6d\u00e9")
    db_session.commit()
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.TECHNICAL, formats=[ReportFormat.CSV],
    )
    generate_report(db_session, report.id)
    art = service.get_artifact(db_session, report.id, ReportFormat.CSV)
    text = storage.read_bytes(art.file_path).decode("utf-8-sig")
    assert "Vuln\u00e9rabilit\u00e9 \u65e5\u672c\u8a9e" in text


def test_long_text_and_url_handling(db_session):
    campaign = _make_campaign(db_session)
    target = _make_target(db_session, campaign)
    f = _make_finding(db_session, campaign, target, title="Long")
    f.description = "A" * 20000
    f.url = "http://example.com/" + "x" * 1500
    db_session.commit()
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.TECHNICAL, formats=[ReportFormat.PDF],
    )
    generate_report(db_session, report.id)
    assert report.status == ReportStatus.COMPLETED
    snapshot = _deserialize_snapshot(storage.read_bytes(report.snapshot_path).decode("utf-8"))
    assert len(snapshot.findings[0].description) <= settings.REPORT_MAX_FINDING_TEXT_CHARS + 20


def test_empty_report_exports(db_session):
    campaign = _make_campaign(db_session)
    db_session.commit()
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.EXECUTIVE, formats=[ReportFormat.PDF, ReportFormat.CSV, ReportFormat.XLSX, ReportFormat.DOCX],
    )
    generate_report(db_session, report.id)
    assert report.status == ReportStatus.COMPLETED
    for fmt in ReportFormat.ALL:
        art = service.get_artifact(db_session, report.id, fmt)
        assert art is not None
        assert storage.file_exists(art.file_path)


def test_large_report_limit(db_session, monkeypatch):
    monkeypatch.setattr(settings, "REPORT_MAX_FINDINGS", 2)
    report = _completed_report(db_session, [ReportFormat.CSV], n=5)
    art = service.get_artifact(db_session, report.id, ReportFormat.CSV)
    text = storage.read_bytes(art.file_path).decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text)))
    assert len(rows) == 1 + 2


# --------------------------------------------------------------------------- #
# C. Security tests
# --------------------------------------------------------------------------- #


def test_formula_injection_neutralized():
    assert neutralize_cell("=1+1").startswith("'")
    assert neutralize_cell("+cmd").startswith("'")
    assert neutralize_cell("-2+3").startswith("'")
    assert neutralize_cell("@SUM(A1)").startswith("'")
    assert neutralize_cell("normal") == "normal"
    assert neutralize_cell(42) == 42


def test_formula_injection_in_csv_output(db_session):
    campaign = _make_campaign(db_session)
    target = _make_target(db_session, campaign)
    _make_finding(db_session, campaign, target, title='=HYPERLINK("http://evil")')
    _make_finding(db_session, campaign, target, title="@cmd", asset="+1")
    db_session.commit()
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.TECHNICAL, formats=[ReportFormat.CSV, ReportFormat.XLSX],
    )
    generate_report(db_session, report.id)
    csv_art = service.get_artifact(db_session, report.id, ReportFormat.CSV)
    text = storage.read_bytes(csv_art.file_path).decode("utf-8-sig")
    assert "'=HYPERLINK" in text
    assert "'@cmd" in text

    xlsx_art = service.get_artifact(db_session, report.id, ReportFormat.XLSX)
    from openpyxl import load_workbook

    wb = load_workbook(io.BytesIO(storage.read_bytes(xlsx_art.file_path)))
    ws = wb["Findings"]
    values = [ws.cell(row=r, column=1).value for r in range(2, ws.max_row + 1)]
    for v in values:
        assert v is None or str(v).startswith("'") or not str(v).startswith(("=", "+", "-", "@"))


def test_html_escaping_in_pdf(db_session):
    campaign = _make_campaign(db_session)
    target = _make_target(db_session, campaign)
    _make_finding(
        db_session, campaign, target,
        title="<script>alert(1)</script><img src=x onerror=alert(1)>",
    )
    db_session.commit()
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.TECHNICAL, formats=[ReportFormat.PDF],
    )
    generate_report(db_session, report.id)
    assert report.status == ReportStatus.COMPLETED
    art = service.get_artifact(db_session, report.id, ReportFormat.PDF)
    assert storage.read_bytes(art.file_path)[:4] == b"%PDF"


def test_docx_escaping_malicious_title(db_session):
    campaign = _make_campaign(db_session)
    target = _make_target(db_session, campaign)
    _make_finding(
        db_session, campaign, target,
        title="</w:t></w:r><w:r><w:t>INJECTED",
    )
    db_session.commit()
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.TECHNICAL, formats=[ReportFormat.DOCX],
    )
    generate_report(db_session, report.id)
    assert report.status == ReportStatus.COMPLETED


def test_path_traversal_rejected_on_read():
    with pytest.raises(ValueError):
        storage.read_bytes("/etc/passwd")
    with pytest.raises(ValueError):
        storage.read_bytes("/app/artifacts/../../etc/passwd")


def test_artifact_path_uses_basename():
    rid = uuid4()
    p = storage.artifact_path(rid, "pdf", "../../../etc/passwd")
    assert p.name == "passwd"
    assert ".." not in str(p)


def test_cross_report_artifact_isolation(db_session):
    r1 = _completed_report(db_session, [ReportFormat.PDF])
    campaign2, _ = _seed_campaign_with_findings(db_session, n=1)
    r2 = service.create_report(
        db_session, campaign_id=campaign2.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    art1 = service.get_artifact(db_session, r1.id, ReportFormat.PDF)
    art2 = service.get_artifact(db_session, r2.id, ReportFormat.PDF)
    assert art1 is not None and art2 is None
    assert str(r1.id) in art1.file_path
    assert str(r2.id) not in art1.file_path


def test_download_requires_completion(db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    with pytest.raises(service.ReportError):
        service.authorize_download(db_session, report.id, ReportFormat.PDF)


def test_raw_scanner_artifact_excluded_by_default(db_session):
    campaign = _make_campaign(db_session)
    target = _make_target(db_session, campaign)
    f = _make_finding(db_session, campaign, target)
    f.evidence = "SECRET BANNER TOKEN"
    db_session.commit()
    snapshot = build_snapshot(
        db_session, report_type=ReportType.TECHNICAL,
        campaign_id=campaign.id, filters={},
    )
    assert snapshot.findings[0].evidence is None


def test_sensitive_fields_not_in_api_response(client, db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    resp = client.get(f"/api/v1/reports/{report.id}")
    assert resp.status_code == 200
    serialized = json.dumps(resp.json())
    assert "snapshot_path" not in serialized
    assert "/app/artifacts" not in serialized
    assert str(report.snapshot_path) not in serialized


def test_bounded_preview(client, db_session):
    campaign, _ = _seed_campaign_with_findings(db_session, n=5)
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    resp = client.get(f"/api/v1/reports/{report.id}/preview")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["findings"]) <= max(1, settings.REPORT_PREVIEW_FINDINGS)


def test_unsafe_format_download_rejected(client, db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    resp2 = client.get(f"/api/v1/reports/{report.id}/download/exe")
    assert resp2.status_code == 400


# --------------------------------------------------------------------------- #
# D. Celery & lifecycle tests
# --------------------------------------------------------------------------- #


def test_report_task_routed_to_reports_queue():
    from app.workers.celery_app import app

    routes = app.conf.task_routes
    assert routes["app.workers.report_tasks.generate_report_task"]["queue"] == "reports"
    assert routes["app.workers.report_tasks.recover_stale_reports_task"]["queue"] == "reports"


def test_reports_queue_declared_and_isolated():
    from app.workers.celery_app import app

    queues = {q.name for q in app.conf.task_queues}
    assert "reports" in queues
    assert app.conf.task_routes["app.workers.report_tasks.generate_report_task"]["queue"] != "scans"


def test_report_task_registered():
    import app.workers.report_tasks  # noqa: F401
    from app.workers.celery_app import app

    app.finalize()
    assert "app.workers.report_tasks.generate_report_task" in app.tasks
    assert "app.workers.report_tasks.recover_stale_reports_task" in app.tasks


def test_report_task_annotation_bounded():
    from app.workers.celery_app import app

    ann = app.conf.task_annotations["app.workers.report_tasks.generate_report_task"]
    assert ann["time_limit"] > 0
    assert ann["soft_time_limit"] > 0
    assert ann["max_retries"] >= 0


def test_successful_generation_lifecycle(db_session):
    report = _completed_report(db_session, [ReportFormat.PDF])
    assert report.status == ReportStatus.COMPLETED
    assert report.completed_at is not None
    assert report.started_at is not None


def test_failed_generation_on_missing_snapshot(db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    os.remove(report.snapshot_path)
    generate_report(db_session, report.id)
    db_session.refresh(report)
    assert report.status == ReportStatus.FAILED
    assert report.error_message


def test_cancellation_of_queued_report(db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    cancelled = service.request_cancel(db_session, report)
    assert cancelled.status == ReportStatus.CANCELLED
    assert cancelled.cancel_requested is True


def test_cannot_cancel_completed_report(db_session):
    report = _completed_report(db_session, [ReportFormat.PDF])
    with pytest.raises(service.ReportError):
        service.request_cancel(db_session, report)


def test_retry_failed_report(db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    service.mark_failed(db_session, report, "boom")
    db_session.refresh(report)
    retried = service.retry_report(db_session, report)
    assert retried.status == ReportStatus.QUEUED
    assert retried.retry_count == 1


def test_retry_bounded_by_max_retries(db_session, monkeypatch):
    monkeypatch.setattr(settings, "REPORT_MAX_RETRIES", 0)
    campaign, _ = _seed_campaign_with_findings(db_session)
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    service.mark_failed(db_session, report, "boom")
    db_session.refresh(report)
    with pytest.raises(service.ReportError):
        service.retry_report(db_session, report)


def test_idempotent_regeneration(db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.CSV],
    )
    generate_report(db_session, report.id)
    report.status = ReportStatus.QUEUED
    db_session.commit()
    generate_report(db_session, report.id)
    artifacts = db_session.query(ReportArtifact).filter(
        ReportArtifact.report_id == report.id, ReportArtifact.format == "csv"
    ).all()
    assert len(artifacts) == 1


def test_stale_processing_recovery(db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    report.status = ReportStatus.PROCESSING
    report.updated_at = datetime.now(timezone.utc) - timedelta(hours=2)
    db_session.commit()
    recovered = service.recover_stale_processing(db_session, stale_after_seconds=60)
    db_session.refresh(report)
    assert recovered >= 1
    assert report.status == ReportStatus.FAILED


# --------------------------------------------------------------------------- #
# E. API contract tests
# --------------------------------------------------------------------------- #


def test_api_create_and_list(client, db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    resp = client.post(
        "/api/v1/reports",
        json={
            "campaign_id": str(campaign.id),
            "report_type": "campaign_assessment",
            "formats": ["pdf", "csv"],
        },
    )
    assert resp.status_code == 202
    body = resp.json()
    assert body["status"] == "queued"
    assert body["formats"] == ["pdf", "csv"]
    assert body["format"] == "pdf"

    listing = client.get("/api/v1/reports")
    assert listing.status_code == 200
    assert listing.json()["meta"]["total"] >= 1


def test_api_invalid_campaign_400(client, db_session):
    resp = client.post(
        "/api/v1/reports",
        json={
            "campaign_id": str(uuid4()),
            "report_type": "campaign_assessment",
            "formats": ["pdf"],
        },
    )
    assert resp.status_code == 400


def test_api_formats_and_templates(client):
    f = client.get("/api/v1/reports/formats")
    assert f.status_code == 200
    assert {x["format"] for x in f.json()["formats"]} == {"pdf", "docx", "csv", "xlsx"}
    t = client.get("/api/v1/reports/templates")
    assert t.status_code == 200
    assert len(t.json()["templates"]) == 4


def test_api_download_and_snapshot_meta(client, db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.CSV],
    )
    generate_report(db_session, report.id)
    dl = client.get(f"/api/v1/reports/{report.id}/download/csv")
    assert dl.status_code == 200
    assert dl.headers["content-type"].startswith("text/csv")
    assert "attachment" in dl.headers["content-disposition"]
    assert dl.headers["x-artifact-sha256"]

    snap = client.get(f"/api/v1/reports/{report.id}/snapshot")
    assert snap.status_code == 200
    assert "checksum" in snap.json()
    assert "/app/artifacts" not in json.dumps(snap.json())


def test_api_dashboard(client, db_session):
    _completed_report(db_session, [ReportFormat.PDF])
    resp = client.get("/api/v1/reports/dashboard")
    assert resp.status_code == 200
    body = resp.json()
    assert body["completed"] >= 1
    assert set(body) == {"total", "queued", "processing", "completed", "failed", "cancelled"}


def test_api_cancel_and_retry(client, db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    report = service.create_report(
        db_session, campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT, formats=[ReportFormat.PDF],
    )
    cancel = client.post(f"/api/v1/reports/{report.id}/cancel")
    assert cancel.status_code == 200
    assert cancel.json()["status"] == "cancelled"

    retry = client.post(f"/api/v1/reports/{report.id}/retry")
    assert retry.status_code == 200
    assert retry.json()["status"] == "queued"


# --------------------------------------------------------------------------- #
# G. Post-Phase-10 UAT remediation: report scope + severity multi-selection
# --------------------------------------------------------------------------- #


def _make_individual_container(db, name="Individual Assessments"):
    """Ad-hoc container campaign that holds manual individual assessments."""

    container = AssessmentCampaign(
        name=name, assessment_type="combined", status="completed"
    )
    db.add(container)
    db.flush()
    return container


def _seed_individual_assessments(db):
    """Two individual assessments (A, B) in one container + an unrelated campaign."""

    container = _make_individual_container(db)
    a = _make_target(db, container, title="Assessment A", target="10.10.0.11")
    b = _make_target(db, container, title="Assessment B", target="10.10.0.12")
    _make_finding(db, container, a, title="A critical", severity="critical")
    _make_finding(db, container, a, title="A low", severity="low")
    _make_finding(db, container, b, title="B high", severity="high")
    unrelated = _make_campaign(db)
    unrelated_target = _make_target(db, unrelated, target="10.10.0.99")
    _make_finding(
        db, unrelated, unrelated_target, title="Unrelated critical", severity="critical"
    )
    db.commit()
    return container, a, b


def _stored_snapshot(report):
    return _deserialize_snapshot(storage.read_bytes(report.snapshot_path).decode("utf-8"))


def _pdf_stream_text(data: bytes) -> str:
    """Best-effort text extraction from a ReportLab PDF using the stdlib only."""

    import base64
    import re
    import zlib

    contents = []
    # (?<!end) is required: without it the pattern matches the "stream" inside
    # every "endstream" keyword and consumes the real stream that follows.
    for match in re.finditer(rb"(?<!end)stream\r?\n(.*?)endstream", data, re.S):
        raw = match.group(1).rstrip(b"\r\n")
        # ReportLab writes content streams as ASCII85 + Flate by default.
        if raw.endswith(b"~>"):
            # ASCII85 EOD marker; Python's a85decode(adobe=False) rejects it.
            raw = raw[:-2]
        try:
            decoded = base64.a85decode(raw, adobe=False)
        except Exception:  # noqa: BLE001 - not ASCII85 encoded
            decoded = None
        if decoded is None:
            # Skip streams that are not text content (images, fonts, ...).
            continue
        try:
            decoded = zlib.decompress(decoded)
        except zlib.error:
            # Not Flate-compressed text content (e.g. an embedded font).
            continue
        contents.append(decoded.decode("latin-1"))
    # Concatenate the text-showing literals so text split into several chunks
    # (e.g. due to kerning) is still matchable as one string.
    literals = []
    for content in contents:
        for literal in re.findall(r"\((?:[^()\\]|\\.)*\)", content):
            literals.append(literal[1:-1].replace("\\(", "(").replace("\\)", ")"))
    return "".join(literals)


# --- Report scope ----------------------------------------------------------- #


def test_individual_assessment_report_isolated(db_session):
    container, a, b = _seed_individual_assessments(db_session)
    report = service.create_report(
        db_session,
        campaign_id=None,
        report_type=ReportType.FINDINGS_EXPORT,
        formats=[ReportFormat.CSV],
        report_scope="individual_assessment",
        assessment_target_id=a.id,
    )
    snapshot = _stored_snapshot(report)
    assert {f.title for f in snapshot.findings} == {"A critical", "A low"}
    assert snapshot.statistics["total_findings"] == 2
    assert snapshot.statistics["severity_counts"]["critical"] == 1
    assert snapshot.statistics["severity_counts"]["low"] == 1
    assert snapshot.statistics["severity_counts"]["high"] == 0
    # The assessment is recorded in the report metadata (report detail view).
    assert json.loads(report.filters_json)["campaign_target_id"] == str(a.id)


def test_individual_assessment_b_isolated_from_a(db_session):
    container, a, b = _seed_individual_assessments(db_session)
    report = service.create_report(
        db_session,
        campaign_id=None,
        report_type=ReportType.FINDINGS_EXPORT,
        formats=[ReportFormat.CSV],
        report_scope="individual_assessment",
        assessment_target_id=b.id,
    )
    snapshot = _stored_snapshot(report)
    assert {f.title for f in snapshot.findings} == {"B high"}


def test_individual_scope_ignores_widening_container_campaign(db_session):
    """Passing the shared container campaign id cannot widen the report."""

    container, a, b = _seed_individual_assessments(db_session)
    report = service.create_report(
        db_session,
        campaign_id=container.id,
        report_type=ReportType.FINDINGS_EXPORT,
        formats=[ReportFormat.CSV],
        report_scope="individual_assessment",
        assessment_target_id=a.id,
    )
    snapshot = _stored_snapshot(report)
    assert {f.title for f in snapshot.findings} == {"A critical", "A low"}


def test_individual_scope_requires_assessment(db_session):
    with pytest.raises(service.ReportError):
        service.create_report(
            db_session,
            campaign_id=None,
            report_type=ReportType.FINDINGS_EXPORT,
            formats=[ReportFormat.CSV],
            report_scope="individual_assessment",
        )


def test_individual_scope_rejects_unknown_assessment(db_session):
    with pytest.raises(service.ReportError):
        service.create_report(
            db_session,
            campaign_id=None,
            report_type=ReportType.FINDINGS_EXPORT,
            formats=[ReportFormat.CSV],
            report_scope="individual_assessment",
            assessment_target_id=uuid4(),
        )


def test_individual_scope_rejects_regular_campaign_target(db_session):
    campaign, target = _seed_campaign_with_findings(db_session)
    with pytest.raises(service.ReportError):
        service.create_report(
            db_session,
            campaign_id=None,
            report_type=ReportType.FINDINGS_EXPORT,
            formats=[ReportFormat.CSV],
            report_scope="individual_assessment",
            assessment_target_id=target.id,
        )


def test_individual_scope_rejects_mismatched_target_filter(db_session):
    container, a, b = _seed_individual_assessments(db_session)
    with pytest.raises(service.ReportError):
        service.create_report(
            db_session,
            campaign_id=None,
            report_type=ReportType.FINDINGS_EXPORT,
            formats=[ReportFormat.CSV],
            report_scope="individual_assessment",
            assessment_target_id=a.id,
            filters={"campaign_target_id": str(b.id)},
        )


def test_individual_scope_rejects_unrelated_campaign(db_session):
    container, a, b = _seed_individual_assessments(db_session)
    other = _make_campaign(db_session)
    with pytest.raises(service.ReportError):
        service.create_report(
            db_session,
            campaign_id=other.id,
            report_type=ReportType.FINDINGS_EXPORT,
            formats=[ReportFormat.CSV],
            report_scope="individual_assessment",
            assessment_target_id=a.id,
        )


def test_campaign_scope_unchanged(db_session):
    campaign, target = _seed_campaign_with_findings(db_session)
    report = service.create_report(
        db_session,
        campaign_id=campaign.id,
        report_type=ReportType.CAMPAIGN_ASSESSMENT,
        formats=[ReportFormat.CSV],
    )
    snapshot = _stored_snapshot(report)
    assert len(snapshot.findings) == 3
    assert snapshot.campaign["id"] == str(campaign.id)


def test_api_individual_scope_forwarded(client, db_session):
    container, a, b = _seed_individual_assessments(db_session)
    resp = client.post(
        "/api/v1/reports",
        json={
            "report_type": "findings_export",
            "formats": ["csv"],
            "report_scope": "individual_assessment",
            "assessment_target_id": str(a.id),
        },
    )
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["filters"]["campaign_target_id"] == str(a.id)
    report = db_session.get(Report, UUID(body["id"]))
    snapshot = _stored_snapshot(report)
    assert {f.title for f in snapshot.findings} == {"A critical", "A low"}


# --- Severity multi-selection ----------------------------------------------- #


def _seed_severity_findings(db):
    campaign = _make_campaign(db)
    target = _make_target(db, campaign)
    for sev in ["critical", "high", "medium", "low", "informational"]:
        _make_finding(db, campaign, target, title=f"SevFinding-{sev}", severity=sev)
    db.commit()
    return campaign


def test_severity_multi_select_filters_snapshot(db_session):
    campaign = _seed_severity_findings(db_session)
    snapshot = build_snapshot(
        db_session,
        report_type=ReportType.TECHNICAL,
        campaign_id=campaign.id,
        filters={"severity": ["high", "medium"]},
    )
    assert {f.severity for f in snapshot.findings} == {"high", "medium"}
    assert snapshot.statistics["total_findings"] == 2
    assert snapshot.statistics["severity_counts"]["critical"] == 0
    assert snapshot.statistics["severity_counts"]["high"] == 1
    assert snapshot.statistics["severity_counts"]["medium"] == 1


def test_severity_all_five_selected(db_session):
    campaign = _seed_severity_findings(db_session)
    all_five = ["critical", "high", "medium", "low", "informational"]
    snapshot = build_snapshot(
        db_session,
        report_type=ReportType.TECHNICAL,
        campaign_id=campaign.id,
        filters={"severity": all_five},
    )
    assert snapshot.statistics["total_findings"] == 5


def test_severity_legacy_string_still_supported(db_session):
    campaign = _seed_severity_findings(db_session)
    snapshot = build_snapshot(
        db_session,
        report_type=ReportType.TECHNICAL,
        campaign_id=campaign.id,
        filters={"severity": "low"},
    )
    assert {f.severity for f in snapshot.findings} == {"low"}


def test_empty_severity_selection_rejected(db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    with pytest.raises(service.ReportError):
        service.create_report(
            db_session,
            campaign_id=campaign.id,
            report_type=ReportType.TECHNICAL,
            formats=[ReportFormat.CSV],
            filters={"severity": []},
        )


def test_invalid_severity_rejected(db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    with pytest.raises(service.ReportError):
        service.create_report(
            db_session,
            campaign_id=campaign.id,
            report_type=ReportType.TECHNICAL,
            formats=[ReportFormat.CSV],
            filters={"severity": ["bogus"]},
        )


def test_api_invalid_severity_400(client, db_session):
    campaign, _ = _seed_campaign_with_findings(db_session)
    resp = client.post(
        "/api/v1/reports",
        json={
            "campaign_id": str(campaign.id),
            "report_type": "technical",
            "formats": ["pdf"],
            "filters": {"severity": ["not-a-severity"]},
        },
    )
    assert resp.status_code == 400


def test_severity_filter_applied_to_csv_export(db_session):
    campaign = _seed_severity_findings(db_session)
    report = service.create_report(
        db_session,
        campaign_id=campaign.id,
        report_type=ReportType.FINDINGS_EXPORT,
        formats=[ReportFormat.CSV],
        filters={"severity": ["high", "medium"]},
    )
    generate_report(db_session, report.id)
    artifact = service.get_artifact(db_session, report.id, ReportFormat.CSV)
    text = storage.read_bytes(artifact.file_path).decode("utf-8")
    assert "SevFinding-high" in text
    assert "SevFinding-medium" in text
    assert "SevFinding-critical" not in text
    assert "SevFinding-informational" not in text


def test_severity_filter_applied_to_pdf(db_session):
    campaign = _seed_severity_findings(db_session)
    report = service.create_report(
        db_session,
        campaign_id=campaign.id,
        report_type=ReportType.TECHNICAL,
        formats=[ReportFormat.PDF],
        filters={"severity": ["low"]},
    )
    generate_report(db_session, report.id)
    artifact = service.get_artifact(db_session, report.id, ReportFormat.PDF)
    data = storage.read_bytes(artifact.file_path)
    assert data[:4] == b"%PDF"
    text = _pdf_stream_text(data)
    assert text, "PDF content streams could not be extracted"
    assert "SevFinding-low" in text
    assert "SevFinding-critical" not in text

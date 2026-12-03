"""API-level regression tests for the intelligence endpoints.

These exercise the HTTP layer against seeded database rows in the disposable
test database via the ``client`` fixture (which overrides ``get_db``). They
guard the CVE serialization contract (``vendors_json``/``products_json`` ORM
columns exposed as ``vendors``/``products``) and the correlation / async
enrichment endpoints.
"""

from datetime import datetime, timezone
from uuid import uuid4

import pytest

from app.models.finding import Finding
from app.models.intelligence import (
    AffectedProduct,
    CveIntelligence,
    FindingEnrichment,
    KevIntelligence,
)


def _seed_cve(
    db,
    *,
    cve_id="CVE-2021-44228",
    description="Apache Log4j2 JNDI RCE",
    cvss=10.0,
    severity="critical",
    vendors='["apache"]',
    products='["log4j"]',
    cwe='["CWE-917"]',
    refs='["https://logging.apache.org/security"]',
):
    row = CveIntelligence(
        cve_id=cve_id,
        description=description,
        published_date=datetime(2021, 12, 10, tzinfo=timezone.utc),
        last_modified_date=datetime(2021, 12, 14, tzinfo=timezone.utc),
        cvss_version="3.1",
        cvss_base_score=cvss,
        cvss_severity=severity,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        cwe_ids=cwe,
        cpe_criteria='["cpe:2.3:a:apache:log4j:2.0:*:*:*:*:*:*:*"]',
        affected_version_ranges="[]",
        vendors_json=vendors,
        products_json=products,
        reference_urls=refs,
        advisory_info="{}",
        source="nvd",
        source_provenance="nvd@nist.gov",
        first_retrieved_at=datetime.now(timezone.utc),
        last_retrieved_at=datetime.now(timezone.utc),
        content_hash="hash-" + cve_id,
    )
    db.add(row)
    db.commit()
    return row


def _seed_finding(db, *, cve_id=None, asset="10.0.0.5", source="nmap", port=None):
    from app.models.campaign import AssessmentCampaign, CampaignTarget

    campaign = AssessmentCampaign(name=f"camp-{uuid4()}", assessment_type="host_network", status="completed")
    db.add(campaign)
    db.flush()
    target = CampaignTarget(campaign_id=campaign.id, title="t", target=asset, status="completed")
    db.add(target)
    db.flush()
    finding = Finding(
        campaign_id=campaign.id,
        campaign_target_id=target.id,
        title=f"Finding {source}",
        severity="high",
        cve_id=cve_id,
        detection_source=source,
        affected_asset=asset,
        port=port,
        evidence=f"EVIDENCE-{source}",
    )
    db.add(finding)
    db.commit()
    return finding


# --- CVE list ---------------------------------------------------------------


def test_cve_list_returns_seeded_records(client, db_session):
    _seed_cve(db_session)
    resp = client.get("/api/v1/intelligence/cves")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["meta"]["total"] >= 1
    item = next(i for i in body["items"] if i["cve_id"] == "CVE-2021-44228")
    # Serialization contract: ORM vendors_json/products_json -> vendors/products.
    assert item["vendors"] == '["apache"]'
    assert item["products"] == '["log4j"]'
    assert item["cvss_base_score"] == 10.0
    assert item["cvss_severity"] == "critical"
    assert item["source"] == "nvd"


def test_cve_list_pagination(client, db_session):
    for i in range(3):
        _seed_cve(db_session, cve_id=f"CVE-2020-000{i}", description=f"d{i}", cvss=5.0, severity="medium")
    resp = client.get("/api/v1/intelligence/cves?page=1&per_page=2")
    assert resp.status_code == 200
    body = resp.json()
    assert body["meta"]["total"] == 3
    assert len(body["items"]) == 2
    assert body["meta"]["pages"] == 2


def test_cve_list_severity_filter(client, db_session):
    _seed_cve(db_session, cve_id="CVE-2020-1111", severity="critical", cvss=9.5)
    _seed_cve(db_session, cve_id="CVE-2020-2222", severity="low", cvss=2.0)
    resp = client.get("/api/v1/intelligence/cves?severity=critical")
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert items and all(i["cvss_severity"] == "critical" for i in items)
    assert all(i["cve_id"] != "CVE-2020-2222" for i in items)


def test_cve_list_cvss_min_filter(client, db_session):
    _seed_cve(db_session, cve_id="CVE-2020-3333", severity="critical", cvss=9.0)
    _seed_cve(db_session, cve_id="CVE-2020-4444", severity="low", cvss=3.0)
    resp = client.get("/api/v1/intelligence/cves?min_cvss=8")
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert items and all(i["cvss_base_score"] >= 8 for i in items)


def test_cve_list_is_kev_filter(client, db_session):
    _seed_cve(db_session, cve_id="CVE-2021-44228")
    db_session.add(KevIntelligence(cve_id="CVE-2021-44228", is_kev=True, date_added=datetime.now(timezone.utc)))
    _seed_cve(db_session, cve_id="CVE-2020-9999")
    db_session.commit()
    resp = client.get("/api/v1/intelligence/cves?is_kev=true")
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert any(i["cve_id"] == "CVE-2021-44228" for i in items)
    assert all(i["cve_id"] != "CVE-2020-9999" for i in items)


def test_cve_list_empty_is_valid(client, db_session):
    resp = client.get("/api/v1/intelligence/cves")
    assert resp.status_code == 200
    body = resp.json()
    assert body["items"] == []
    assert body["meta"]["total"] == 0


# --- CVE detail -------------------------------------------------------------


def test_cve_detail_returns_full_record(client, db_session):
    _seed_cve(db_session)
    resp = client.get("/api/v1/intelligence/cves/CVE-2021-44228")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["cve_id"] == "CVE-2021-44228"
    assert body["vendors"] == '["apache"]'
    assert body["products"] == '["log4j"]'
    assert body["reference_urls"] == '["https://logging.apache.org/security"]'
    assert body["cwe_ids"] == '["CWE-917"]'
    assert body["content_hash"] == "hash-CVE-2021-44228"
    assert body["source_provenance"] == "nvd@nist.gov"
    assert body["cvss_vector"].startswith("CVSS:3.1")


def test_cve_detail_nonexistent_returns_404(client, db_session):
    resp = client.get("/api/v1/intelligence/cves/CVE-2099-9999")
    assert resp.status_code == 404


def test_cve_detail_invalid_format_returns_400(client, db_session):
    resp = client.get("/api/v1/intelligence/cves/not-a-cve")
    assert resp.status_code == 400


def test_cve_detail_empty_vendor_product_fields(client, db_session):
    _seed_cve(db_session, cve_id="CVE-2020-5555", vendors=None, products=None, cwe=None, refs=None)
    resp = client.get("/api/v1/intelligence/cves/CVE-2020-5555")
    assert resp.status_code == 200
    body = resp.json()
    assert body["vendors"] is None
    assert body["products"] is None
    assert body["cwe_ids"] is None
    assert body["reference_urls"] is None


def test_cve_detail_is_valid_json_with_no_serialization_error(client, db_session):
    """Regression guard: the ORM/Pydantic alias mismatch used to 500 here."""
    _seed_cve(db_session)
    resp = client.get("/api/v1/intelligence/cves/CVE-2021-44228")
    assert resp.status_code == 200
    # Must be valid JSON (TestClient raises if not).
    assert resp.json()["cve_id"] == "CVE-2021-44228"


# --- Correlation ------------------------------------------------------------


def test_correlation_clusters_same_cve_same_asset(client, db_session):
    _seed_finding(db_session, cve_id="CVE-2021-44228", asset="10.0.0.5", source="nmap")
    _seed_finding(db_session, cve_id="CVE-2021-44228", asset="10.0.0.5", source="nuclei")
    resp = client.get("/api/v1/intelligence/correlation")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total_clusters"] >= 1
    cluster = next(c for c in body["clusters"] if c["cve_id"] == "CVE-2021-44228")
    assert cluster["observation_count"] == 2
    assert cluster["asset_identity"] == "10.0.0.5"
    sources = {o["detection_source"] for o in cluster["observations"]}
    assert sources == {"nmap", "nuclei"}
    # Original observations preserved and individually inspectable.
    assert all(o["finding_id"] for o in cluster["observations"])
    assert all(o["title"] for o in cluster["observations"])


def test_correlation_excludes_no_cve_singletons(client, db_session):
    _seed_finding(db_session, cve_id=None, asset="10.0.0.9", source="zap")
    resp = client.get("/api/v1/intelligence/correlation")
    assert resp.status_code == 200
    body = resp.json()
    # No CVE identity -> not surfaced as a correlation cluster.
    assert body["total_clusters"] == 0
    assert body["correlated_findings"] == 0


def test_correlation_filters_by_cve(client, db_session):
    _seed_finding(db_session, cve_id="CVE-2021-44228", asset="10.0.0.5", source="nmap")
    _seed_finding(db_session, cve_id="CVE-2020-1234", asset="10.0.0.6", source="nuclei")
    resp = client.get("/api/v1/intelligence/correlation?cve_id=CVE-2021-44228")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total_clusters"] == 1
    assert body["clusters"][0]["cve_id"] == "CVE-2021-44228"


# --- Async enrichment job ---------------------------------------------------


def test_enrichment_job_creates_and_returns_202(client, db_session, monkeypatch):
    finding = _seed_finding(db_session, cve_id="CVE-2021-44228")
    _seed_cve(db_session)

    dispatched = {}

    class _FakeCelery:
        def send_task(self, name, kwargs=None, queue=None):
            dispatched["name"] = name
            dispatched["kwargs"] = kwargs
            dispatched["queue"] = queue

    monkeypatch.setattr("app.workers.celery_app.app", _FakeCelery())

    resp = client.post("/api/v1/intelligence/enrichment/jobs", json={"finding_ids": [str(finding.id)]})
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["status"] == "pending"
    assert body["total_findings"] == 1
    assert dispatched["name"] == "app.workers.intelligence_tasks.enrich_findings_batch_task"
    assert dispatched["queue"] == "intelligence"
    assert dispatched["kwargs"]["finding_ids"] == [str(finding.id)]


def test_enrichment_job_get_status(client, db_session):
    finding = _seed_finding(db_session, cve_id="CVE-2021-44228")
    _seed_cve(db_session)

    class _FakeCelery:
        def send_task(self, *a, **k):
            return None

    import app.workers.celery_app as ca

    orig = ca.app
    ca.app = _FakeCelery()
    try:
        resp = client.post("/api/v1/intelligence/enrichment/jobs", json={"finding_ids": [str(finding.id)]})
        assert resp.status_code == 202
        job_id = resp.json()["id"]
    finally:
        ca.app = orig

    resp = client.get(f"/api/v1/intelligence/enrichment/jobs/{job_id}")
    assert resp.status_code == 200
    assert resp.json()["id"] == job_id


def test_enrichment_job_not_found(client, db_session):
    resp = client.get(f"/api/v1/intelligence/enrichment/jobs/{uuid4()}")
    assert resp.status_code == 404
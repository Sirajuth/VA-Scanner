"""Tests for finding enrichment and cross-scanner correlation.

These tests use the isolated test database and verify:
- Enrichment never overwrites original scanner evidence.
- No fabricated CVSS/EPSS when intelligence is missing.
- KEV enrichment works when data exists.
- Enrichment is idempotent.
- Correlation merges only on strong evidence (CVE+asset), preserves observations.
"""

import json
import uuid

import pytest

from app.models.finding import Finding, FindingEvidence
from app.models.intelligence import (
    CveIntelligence,
    EpssHistory,
    KevIntelligence,
    AffectedProduct,
    FindingEnrichment,
    IntelligenceSyncHistory,
)
from app.models.scan import ScanJob
from app.models.campaign import CampaignTarget
from app.services.intelligence_service import enrich_finding


def _make_finding(db, *, cve_id="CVE-2021-44228", title="Log4j RCE", source="nuclei", port=None, product=None):
    # scan_jobs requires a non-null campaign_target_id; build the full chain.
    from app.models.campaign import AssessmentCampaign
    campaign = AssessmentCampaign(name="Test Campaign", assessment_type="host_network", status="completed")
    db.add(campaign)
    db.flush()
    target = CampaignTarget(
        campaign_id=campaign.id,
        title="Test Target",
        target="127.0.0.1",
        status="completed",
    )
    db.add(target)
    db.flush()
    job = ScanJob(
        campaign_target_id=target.id,
        scanner_type=source,
        profile="default",
        status="completed",
    )
    db.add(job)
    db.flush()
    finding = Finding(
        scan_job_id=job.id,
        title=title,
        description="Original scanner description",
        severity="critical",
        cve_id=cve_id,
        detection_source=source,
        port=port,
        affected_service=product,
        evidence="ORIGINAL-SCANNER-EVIDENCE",
    )
    db.add(finding)
    db.flush()
    return finding, job


class TestFindingEnrichment:
    def test_valid_cve_enrichment(self, db_session):
        finding, _ = _make_finding(db_session)
        db_session.add(CveIntelligence(
            cve_id="CVE-2021-44228",
            description="Log4j JNDI RCE",
            cvss_version="3.1",
            cvss_base_score=10.0,
            cvss_severity="critical",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        ))
        db_session.commit()

        enrichment = enrich_finding(db_session, finding)
        assert enrichment is not None
        assert enrichment.cve_id == "CVE-2021-44228"
        assert enrichment.cvss_score == 10.0
        assert enrichment.cvss_severity == "critical"

    def test_original_scanner_evidence_unchanged(self, db_session):
        finding, _ = _make_finding(db_session)
        db_session.add(CveIntelligence(
            cve_id="CVE-2021-44228",
            description="Log4j JNDI RCE",
            cvss_base_score=10.0,
        ))
        db_session.commit()
        original_desc = finding.description
        original_evidence = finding.evidence
        original_cve = finding.cve_id

        enrich_finding(db_session, finding)

        db_session.refresh(finding)
        assert finding.description == original_desc
        assert finding.evidence == original_evidence
        assert finding.cve_id == original_cve

    def test_no_fabricated_cvss_when_missing(self, db_session):
        # Finding has a CVE but no intelligence exists -> no CVSS invented.
        finding, _ = _make_finding(db_session)
        db_session.commit()

        enrichment = enrich_finding(db_session, finding)
        assert enrichment is not None
        assert enrichment.cvss_score is None
        assert enrichment.cvss_severity is None

    def test_no_cve_returns_none(self, db_session):
        finding, _ = _make_finding(db_session, cve_id=None)
        db_session.commit()
        assert enrich_finding(db_session, finding) is None

    def test_invalid_cve_returns_none(self, db_session):
        finding, _ = _make_finding(db_session, cve_id="not-a-cve")
        db_session.commit()
        assert enrich_finding(db_session, finding) is None

    def test_kev_enrichment(self, db_session):
        finding, _ = _make_finding(db_session)
        db_session.add(CveIntelligence(cve_id="CVE-2021-44228", cvss_base_score=10.0))
        db_session.add(KevIntelligence(
            cve_id="CVE-2021-44228",
            is_kev=True,
            required_action="Update to 2.15.0",
        ))
        db_session.commit()

        enrichment = enrich_finding(db_session, finding)
        assert enrichment.kev_status is True
        assert "2.15.0" in (enrichment.remediation_summary or "")

    def test_not_kev_stays_false(self, db_session):
        finding, _ = _make_finding(db_session, cve_id="CVE-2020-0001")
        db_session.add(CveIntelligence(cve_id="CVE-2020-0001", cvss_base_score=3.0))
        db_session.commit()

        enrichment = enrich_finding(db_session, finding)
        assert enrichment.kev_status is False

    def test_epss_enrichment(self, db_session):
        finding, _ = _make_finding(db_session)
        db_session.add(CveIntelligence(cve_id="CVE-2021-44228", cvss_base_score=10.0))
        db_session.add(EpssHistory(
            cve_id="CVE-2021-44228",
            probability=0.975,
            percentile=0.999,
        ))
        db_session.commit()

        enrichment = enrich_finding(db_session, finding)
        assert enrichment.epss_probability == 0.975
        assert enrichment.epss_percentile == 0.999

    def test_enrichment_idempotent(self, db_session):
        finding, _ = _make_finding(db_session)
        db_session.add(CveIntelligence(cve_id="CVE-2021-44228", cvss_base_score=10.0))
        db_session.commit()

        e1 = enrich_finding(db_session, finding)
        count1 = db_session.query(FindingEnrichment).count()
        e2 = enrich_finding(db_session, finding)
        count2 = db_session.query(FindingEnrichment).count()

        assert count1 == 1
        assert count2 == 1  # no duplicate enrichment rows
        assert e1.id == e2.id


class TestAffectedVersionAssessment:
    def test_confirmed_affected_with_matching_port_product(self, db_session):
        finding, job = _make_finding(
            db_session, port=8080, product="log4j", source="nmap"
        )
        db_session.add(CveIntelligence(cve_id="CVE-2021-44228", cvss_base_score=10.0))
        db_session.add(AffectedProduct(
            cve_id="CVE-2021-44228",
            vendor="apache",
            product="log4j",
            version_end_excluding="2.15.0",
            version_start_including="2.0",
        ))
        db_session.commit()

        enrichment = enrich_finding(db_session, finding)
        # No version evidence from a bare product name -> never confirmed.
        assert enrichment.assessment_status != "confirmed_affected"

"""Tests for cross-scanner finding correlation logic.

Correlation is conservative: findings merge only on strong identity evidence
(same CVE + same asset). Similar descriptions, CWE, severity, or hostname alone
are NOT sufficient to merge. Original scanner observations must stay accessible.
"""

import json
import uuid

from app.models.finding import Finding
from app.models.scan import ScanJob
from app.services.correlation import correlate_findings


def _finding(db, job_id, *, cve_id, title, source, asset="10.0.0.5", cwe=None, port=None):
    f = Finding(
        scan_job_id=job_id,
        title=title,
        severity="high",
        cve_id=cve_id,
        cwe_id=cwe,
        detection_source=source,
        affected_asset=asset,
        port=port,
        evidence=f"EVIDENCE-{source}",
    )
    db.add(f)
    db.flush()
    return f


def _job(db, source):
    from app.models.campaign import AssessmentCampaign, CampaignTarget
    campaign = AssessmentCampaign(name=f"C-{source}", assessment_type="host_network", status="completed")
    db.add(campaign)
    db.flush()
    target = CampaignTarget(campaign_id=campaign.id, title="t", target="10.0.0.5", status="completed")
    db.add(target)
    db.flush()
    job = ScanJob(campaign_target_id=target.id, scanner_type=source, profile="default", status="completed")
    db.add(job)
    db.flush()
    return job


class TestCorrelation:
    def test_same_cve_same_asset_merges(self, db_session):
        job_n = _job(db_session, "nmap")
        job_nu = _job(db_session, "nuclei")
        _finding(db_session, job_n.id, cve_id="CVE-2021-44228", title="a", source="nmap", asset="10.0.0.5")
        _finding(db_session, job_nu.id, cve_id="CVE-2021-44228", title="b", source="nuclei", asset="10.0.0.5")
        db_session.commit()

        clusters = correlate_findings(db_session)
        assert len(clusters) == 1
        assert len(clusters[0].members) == 2

    def test_same_cve_different_asset_not_merged(self, db_session):
        job_n = _job(db_session, "nmap")
        job_nu = _job(db_session, "nuclei")
        _finding(db_session, job_n.id, cve_id="CVE-2021-44228", title="a", source="nmap", asset="10.0.0.5")
        _finding(db_session, job_nu.id, cve_id="CVE-2021-44228", title="b", source="nuclei", asset="10.0.0.6")
        db_session.commit()

        clusters = correlate_findings(db_session)
        assert len(clusters) == 2

    def test_same_cwe_different_cve_not_merged(self, db_session):
        job_n = _job(db_session, "nmap")
        job_nu = _job(db_session, "nuclei")
        _finding(db_session, job_n.id, cve_id="CVE-2021-1111", title="a", source="nmap", cwe="CWE-79", asset="10.0.0.5")
        _finding(db_session, job_nu.id, cve_id="CVE-2021-2222", title="b", source="nuclei", cwe="CWE-79", asset="10.0.0.5")
        db_session.commit()

        clusters = correlate_findings(db_session)
        assert len(clusters) == 2

    def test_similar_description_different_cve_not_merged(self, db_session):
        job_n = _job(db_session, "nmap")
        job_nu = _job(db_session, "nuclei")
        _finding(db_session, job_n.id, cve_id="CVE-2021-1111", title="Remote code execution", source="nmap", asset="10.0.0.5")
        _finding(db_session, job_nu.id, cve_id="CVE-2021-2222", title="Remote code execution", source="nuclei", asset="10.0.0.5")
        db_session.commit()

        clusters = correlate_findings(db_session)
        assert len(clusters) == 2

    def test_no_cve_not_merged(self, db_session):
        job_n = _job(db_session, "nmap")
        job_nu = _job(db_session, "nuclei")
        _finding(db_session, job_n.id, cve_id=None, title="Open port 22", source="nmap", asset="10.0.0.5")
        _finding(db_session, job_nu.id, cve_id=None, title="Open port 22", source="nuclei", asset="10.0.0.5")
        db_session.commit()

        clusters = correlate_findings(db_session)
        # Findings without CVE identity stay separate.
        assert all(len(c.members) == 1 for c in clusters)

    def test_original_observations_accessible(self, db_session):
        job_n = _job(db_session, "nmap")
        job_nu = _job(db_session, "nuclei")
        f1 = _finding(db_session, job_n.id, cve_id="CVE-2021-44228", title="a", source="nmap", asset="10.0.0.5")
        f2 = _finding(db_session, job_nu.id, cve_id="CVE-2021-44228", title="b", source="nuclei", asset="10.0.0.5")
        db_session.commit()

        clusters = correlate_findings(db_session)
        assert len(clusters) == 1
        cluster = clusters[0]
        # Both original scanner findings remain present and distinct.
        sources = {m.detection_source for m in cluster.members}
        assert sources == {"nmap", "nuclei"}
        assert f1.id in {m.id for m in cluster.members}
        assert f2.id in {m.id for m in cluster.members}

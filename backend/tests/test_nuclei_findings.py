"""Tests for Nuclei finding normalisation and deduplication."""

from app.services.nuclei_findings import build_findings
from app.services.nuclei_parser import parse_nuclei_jsonl


import json


def _jsonl(records):
    return "\n".join(json.dumps(r) for r in records) + "\n"


def _record(template_id="cve-2021-44228", matched_at="http://h:8080/", **info_over):
    info = {
        "name": "Log4Shell",
        "severity": "critical",
        "classification": {
            "cve-id": ["CVE-2021-44228"],
            "cwe-id": ["CWE-502"],
            "cvss-score": 10.0,
        },
    }
    info.update(info_over)
    return {
        "template-id": template_id,
        "info": info,
        "matcher-status": True,
        "matched-at": matched_at,
        "host": matched_at,
    }


def test_build_finding_maps_fields():
    run = parse_nuclei_jsonl(_jsonl([_record()]))
    findings = build_findings(run, "http://h:8080/")
    assert len(findings) == 1
    f = findings[0]
    assert f["detection_source"] == "nuclei"
    assert f["title"] == "Log4Shell"
    assert f["severity"] == "critical"
    assert f["cve_id"] == "CVE-2021-44228"
    assert f["cwe_id"] == "CWE-502"
    assert f["cvss_score"] == 10.0
    assert f["port"] == 8080
    assert f["verification_status"] == "unverified"
    assert f["scanner_finding_id"].startswith("nuclei:")


def test_dedup_same_match():
    run = parse_nuclei_jsonl(_jsonl([_record(), _record()]))
    findings = build_findings(run, "http://h:8080/")
    assert len(findings) == 1


def test_distinct_templates_not_merged():
    run = parse_nuclei_jsonl(
        _jsonl([_record(template_id="a"), _record(template_id="b")])
    )
    findings = build_findings(run, "http://h:8080/")
    assert len(findings) == 2


def test_distinct_endpoints_not_merged():
    run = parse_nuclei_jsonl(
        _jsonl(
            [
                _record(template_id="a", matched_at="http://h:80/x"),
                _record(template_id="a", matched_at="http://h:80/y"),
            ]
        )
    )
    findings = build_findings(run, "http://h:80/")
    assert len(findings) == 2


def test_references_included():
    run = parse_nuclei_jsonl(_jsonl([_record()]))
    f = build_findings(run, "http://h:8080/")[0]
    refs = f["references"]
    assert any(r["reference_id"] == "CVE-2021-44228" for r in refs)


def test_no_fabricated_cvss():
    # A match with no classification and no CVE reference anywhere must not
    # produce a fabricated CVE / CVSS. Use a template whose ID carries no CVE.
    record = _record(template_id="nginx-version-detect")
    record["info"]["classification"] = {}
    record["info"]["tags"] = ["tech"]
    run = parse_nuclei_jsonl(_jsonl([record]))
    f = build_findings(run, "http://h:8080/")[0]
    assert f["cvss_score"] is None
    assert f["cve_id"] is None
    assert f["cwe_id"] is None


def test_evidence_present():
    run = parse_nuclei_jsonl(_jsonl([_record()]))
    f = build_findings(run, "http://h:8080/")[0]
    assert "Log4Shell" in f["evidence"]
    assert f["raw_evidence"]
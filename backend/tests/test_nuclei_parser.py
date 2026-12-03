"""Tests for the Nuclei JSONL parser."""

import json

from app.services.nuclei_parser import parse_nuclei_jsonl


def _record(**overrides):
    record = {
        "template-id": "cve-2021-44228",
        "info": {
            "name": "Apache Log4j RCE",
            "severity": "critical",
            "author": ["author1"],
            "tags": ["cve", "rce"],
            "description": "Log4Shell JNDI injection",
            "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
            "classification": {
                "cve-id": ["CVE-2021-44228"],
                "cwe-id": ["CWE-502"],
                "cvss-score": 10.0,
            },
        },
        "matcher-status": True,
        "matcher-name": "rce",
        "matched-at": "http://127.0.0.1:8080/",
        "host": "http://127.0.0.1:8080",
        "ip": "127.0.0.1",
        "extracted-results": ["${jndi:ldap://x"],
        "timestamp": "2026-12-02T00:00:00Z",
    }
    record.update(overrides)
    return json.dumps(record)


def test_parses_complete_record():
    run = parse_nuclei_jsonl(_record() + "\n")
    assert run.parsed_lines == 1
    assert run.malformed_lines == 0
    result = run.results[0]
    assert result.template_id == "cve-2021-44228"
    assert result.severity == "critical"
    assert result.cves == ["CVE-2021-44228"]
    assert result.cwes == ["CWE-502"]
    assert result.cvss_score == 10.0
    assert result.port == 8080
    assert result.scheme == "http"
    assert "cve" in result.tags
    assert result.matcher_status is True


def test_multiple_records():
    payload = _record() + "\n" + _record(template_id="nginx-detect", info={"name": "Nginx", "severity": "info"}) + "\n"
    run = parse_nuclei_jsonl(payload)
    assert run.parsed_lines == 2
    assert len(run.results) == 2


def test_malformed_line_skipped():
    payload = _record() + "\nnot json at all\n"
    run = parse_nuclei_jsonl(payload)
    assert run.parsed_lines == 1
    assert run.malformed_lines == 1
    assert run.parse_errors


def test_truncated_line_handled():
    payload = _record() + '\n{"template-id":"partial"'
    run = parse_nuclei_jsonl(payload)
    assert run.parsed_lines == 1
    assert run.malformed_lines == 1


def test_empty_output():
    run = parse_nuclei_jsonl("")
    assert run.results == []
    assert run.total_lines == 0


def test_missing_optional_fields():
    minimal = json.dumps({"template-id": "minimal", "info": {}}) + "\n"
    run = parse_nuclei_jsonl(minimal)
    assert run.parsed_lines == 1
    result = run.results[0]
    assert result.cves == []
    assert result.cvss_score is None
    assert result.port is None
    assert result.severity == "info"


def test_record_without_template_id_skipped():
    payload = json.dumps({"info": {"name": "no id"}}) + "\n"
    run = parse_nuclei_jsonl(payload)
    assert run.results == []


def test_severity_alias_normalised():
    payload = _record(info={"name": "x", "severity": "informational"}) + "\n"
    run = parse_nuclei_jsonl(payload)
    assert run.results[0].severity == "info"


def test_invalid_severity_falls_back():
    payload = _record(info={"name": "x", "severity": "bogus"}) + "\n"
    run = parse_nuclei_jsonl(payload)
    assert run.results[0].severity == "info"
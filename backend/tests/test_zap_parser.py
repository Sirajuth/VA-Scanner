"""Unit tests for the ZAP alert parser and finding normalisation."""

import json

from app.services.zap_findings import build_findings
from app.services.zap_parser import parse_zap_alerts


def _alert(**overrides):
    base = {
        "pluginid": "10038",
        "alert": "Web Browser XSS Protection Not Enabled",
        "riskdesc": "Medium (Content-Type Header Missing)",
        "confidence": "Low",
        "uri": "http://localhost:8080/index.html",
        "method": "GET",
        "param": "",
        "attack": "",
        "evidence": "",
        "desc": "<p>Missing X-Frame-Options.</p>",
        "solution": "<p>Set the header.</p>",
        "reference": "<p>https://example.com/docs</p>",
        "cweid": "693",
        "wascid": "15",
        "sourceid": "3",
        "messageid": "42",
        "alertRef": "10038",
    }
    base.update(overrides)
    return base


def test_parse_single_alert():
    run = parse_zap_alerts(json.dumps({"alerts": [_alert()]}))
    assert run.parsed_alerts == 1
    assert run.malformed_records == 0
    alert = run.alerts[0]
    assert alert.plugin_id == "10038"
    assert alert.name == "Web Browser XSS Protection Not Enabled"
    assert alert.risk == "medium"
    assert alert.confidence == "low"
    assert alert.cwe_id == "693"
    assert alert.url == "http://localhost:8080/index.html"
    assert alert.method == "GET"


def test_risk_normalisation_variants():
    for raw_risk, expected in [
        ("High (Error)", "high"),
        ("Medium (Warning)", "medium"),
        ("Low", "low"),
        ("Informational", "informational"),
        ("Informational (Issue)", "informational"),
        ("", "informational"),
        (None, "informational"),
    ]:
        run = parse_zap_alerts(json.dumps({"alerts": [_alert(riskdesc=raw_risk)]}))
        assert run.alerts[0].risk == expected, (raw_risk, expected)


def test_missing_optional_fields_tolerated():
    minimal = {"pluginid": "2", "alert": "Incomplete"},
    run = parse_zap_alerts(json.dumps({"alerts": [{"pluginid": "2", "alert": "Incomplete"}]}))
    assert run.parsed_alerts == 1
    alert = run.alerts[0]
    assert alert.url is None
    assert alert.cwe_id is None
    assert alert.confidence == ""


def test_alert_without_plugin_id_skipped_as_malformed():
    run = parse_zap_alerts(json.dumps({"alerts": [{"alert": "No plugin id"}]}))
    assert run.parsed_alerts == 0
    assert run.malformed_records == 1


def test_malformed_json_recorded():
    run = parse_zap_alerts("not json at all")
    assert run.parsed_alerts == 0
    assert run.malformed_records >= 1
    assert run.parse_errors


def test_bare_list_accepted():
    run = parse_zap_alerts(json.dumps([_alert(), _alert(pluginid="40018")]))
    assert run.parsed_alerts == 2


def test_empty_input():
    run = parse_zap_alerts("")
    assert run.parsed_alerts == 0
    assert run.parse_errors == []


def test_huge_record_skipped():
    big = _alert(desc="A" * 2_000_000)
    run = parse_zap_alerts(json.dumps({"alerts": [big]}))
    # Over the per-record char cap -> skipped and counted as malformed.
    assert run.parsed_alerts == 0
    assert run.malformed_records == 1


def test_build_findings_mapping():
    run = parse_zap_alerts(json.dumps({"alerts": [_alert()]}))
    findings = build_findings(run, "http://localhost:8080")
    assert len(findings) == 1
    finding = findings[0]
    assert finding["detection_source"] == "zap"
    assert finding["severity"] == "medium"
    assert finding["title"] == "Web Browser XSS Protection Not Enabled"
    assert finding["cwe_id"] == "CWE-693"
    assert finding["url"] == "http://localhost:8080/index.html"
    # ZAP never fabricates CVE/CVSS.
    assert finding["cve_id"] is None
    assert finding["cvss_score"] is None
    assert "Plugin ID: 10038" in finding["evidence"]
    assert "Confidence: low" in finding["evidence"]


def test_build_findings_deduplication():
    run = parse_zap_alerts(json.dumps({"alerts": [_alert(), _alert()]}))
    findings = build_findings(run, "http://localhost:8080")
    # Same plugin + endpoint + method + param -> collapsed to one.
    assert len(findings) == 1


def test_distinct_params_not_merged():
    a = _alert(param="id")
    b = _alert(param="q")
    run = parse_zap_alerts(json.dumps({"alerts": [a, b]}))
    findings = build_findings(run, "http://localhost:8080")
    assert len(findings) == 2


def test_scanner_finding_id_is_stable_and_provenance_tagged():
    run = parse_zap_alerts(json.dumps({"alerts": [_alert()]}))
    finding = build_findings(run, "http://localhost:8080")[0]
    assert finding["scanner_finding_id"].startswith("zap:10038:")


def test_non_digit_cwe_preserved_not_prefixed():
    run = parse_zap_alerts(json.dumps({"alerts": [_alert(cweid="unknown")]}))
    finding = build_findings(run, "http://localhost:8080")[0]
    assert finding["cwe_id"] == "unknown"
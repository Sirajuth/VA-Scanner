"""Tests for NSE-driven finding normalisation (no fabricated vulnerabilities)."""

from pathlib import Path

from app.services.nmap_findings import (
    STATE_LIKELY,
    STATE_NOT_VULNERABLE,
    STATE_UNKNOWN,
    STATE_VULNERABLE,
    build_findings,
    classify_script_state,
)
from app.services.nmap_parser import NmapScript, parse_nmap_xml
from app.services.nmap_profiles import APPROVED_NSE_SCRIPTS

FIXTURES = Path(__file__).parent / "fixtures"


def _run():
    return parse_nmap_xml((FIXTURES / "nmap_scan.xml").read_text(encoding="utf-8"))


def test_open_ports_alone_do_not_create_findings():
    run = _run()
    findings = build_findings(run)
    assert findings, "the fixture contains one confirmed NSE vulnerability"
    # ssl-heartbleed + two signature-based configuration observations.
    assert len(findings) == 3
    for finding in findings:
        script_id = finding["scanner_finding_id"].split(":")[1]
        assert script_id in APPROVED_NSE_SCRIPTS, script_id
        assert "open port" not in finding["title"].lower()


def test_confirmed_nse_vulnerability_becomes_a_finding():
    findings = build_findings(_run())
    heartbleed = [f for f in findings if "ssl-heartbleed" in f["scanner_finding_id"]]
    assert len(heartbleed) == 1
    finding = heartbleed[0]
    assert finding["severity"] == "high"
    assert finding["cve_id"] == "CVE-2014-0160"
    assert finding["port"] == 443
    assert finding["protocol"] == "tcp"
    assert finding["verification_status"] == "unverified"
    assert "CVE-2014-0160" in finding["evidence"]
    assert any(ref["reference_id"] == "CVE-2014-0160" for ref in finding["references"])


def test_not_vulnerable_scripts_do_not_create_findings():
    findings = build_findings(_run())
    assert not any("ms17-010" in f["scanner_finding_id"] for f in findings)


def test_signature_based_low_severity_observations_have_no_invented_cve():
    findings = build_findings(_run())
    by_script = {f["scanner_finding_id"].split(":")[1]: f for f in findings}
    assert "http-security-headers" in by_script
    header_finding = by_script["http-security-headers"]
    assert header_finding["severity"] == "low"
    assert header_finding["cve_id"] is None
    assert header_finding["cvss_score"] is None


def test_script_states_are_classified():
    assert classify_script_state(NmapScript("x", "State: VULNERABLE")) == STATE_VULNERABLE
    assert (
        classify_script_state(NmapScript("x", "State: LIKELY VULNERABLE"))
        == STATE_LIKELY
    )
    assert (
        classify_script_state(NmapScript("x", "State: NOT VULNERABLE"))
        == STATE_NOT_VULNERABLE
    )
    assert classify_script_state(NmapScript("x", "nothing to see")) == STATE_UNKNOWN


def test_likely_state_degrades_severity_and_is_labelled():
    run = _run()
    for host in run.hosts:
        for port in host.ports:
            for script in port.scripts:
                if script.script_id == "ssl-heartbleed":
                    script.output = "State: LIKELY VULNERABLE"
                    script.elements = {}
    findings = build_findings(run)
    heartbleed = [f for f in findings if "ssl-heartbleed" in f["scanner_finding_id"]][0]
    assert heartbleed["severity"] == "medium"
    assert heartbleed["title"].startswith("Potential:")


def test_unknown_scripts_are_ignored():
    run = _run()
    for host in run.hosts:
        host.scripts.append(NmapScript("some-random-script", "VULNERABLE"))
    findings = build_findings(run)
    assert not any("some-random-script" in f["scanner_finding_id"] for f in findings)

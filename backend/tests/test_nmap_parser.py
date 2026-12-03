"""Tests for the Nmap XML parser using realistic/partial XML input."""

from pathlib import Path

import pytest

from app.services.nmap_parser import parse_nmap_xml

FIXTURES = Path(__file__).parent / "fixtures"


def _fixture_text() -> str:
    return (FIXTURES / "nmap_scan.xml").read_text(encoding="utf-8")


def test_parses_hosts_hostnames_and_status():
    run = parse_nmap_xml(_fixture_text())
    assert not run.partial
    assert run.scanner_version == "7.94"
    assert len(run.hosts) == 3

    first = run.hosts[0]
    assert first.address == "192.0.2.10"
    assert first.address_type == "ipv4"
    assert first.status == "up"
    assert first.status_reason == "syn-ack"
    assert "web.example.test" in first.hostnames
    assert first.mac_address == "00:11:22:33:44:55"
    assert first.vendor == "Acme Networks"
    assert first.started_at is not None and first.finished_at is not None


def test_parses_ports_states_and_services():
    run = parse_nmap_xml(_fixture_text())
    first = run.hosts[0]
    by_port = {port.port: port for port in first.ports}

    assert by_port[80].state == "open"
    assert by_port[80].protocol == "tcp"
    assert by_port[80].service is not None
    assert by_port[80].service.product == "nginx"
    assert by_port[80].service.version == "1.18.0"
    assert by_port[80].service.extra_info == "Ubuntu"
    assert by_port[80].service.detection_method == "probed"
    assert by_port[80].service.confidence == 10
    assert "cpe:/a:igor_sysoev:nginx:1.18.0" in by_port[80].service.cpes

    assert by_port[8080].state == "filtered"
    assert by_port[22].state == "closed"
    # bulk "extraports" summary is preserved
    assert first.extra_ports.get("closed") == 96


def test_parses_os_detection():
    run = parse_nmap_xml(_fixture_text())
    first = run.hosts[0]
    assert len(first.os_matches) == 2
    best = first.best_os
    assert best is not None
    assert best.name.startswith("Linux")
    assert best.accuracy == 98
    assert best.family == "Linux"
    assert "cpe:/o:linux:linux_kernel:5" in best.cpes


def test_parses_nse_scripts_and_structured_elements():
    run = parse_nmap_xml(_fixture_text())
    first = run.hosts[0]
    scripts = {script.script_id: script for port in first.ports for script in port.scripts}

    assert "ssl-heartbleed" in scripts
    heartbleed = scripts["ssl-heartbleed"]
    assert heartbleed.port == 443
    assert "VULNERABLE" in (heartbleed.output or "")
    assert heartbleed.elements.get("state") == "VULNERABLE"

    assert first.scripts and first.scripts[0].script_id == "smb-os-discovery"
    second = run.hosts[1]
    smb = {script.script_id: script for port in second.ports for script in port.scripts}
    assert smb["smb-vuln-ms17-010"].elements.get("state") == "NOT VULNERABLE"


def test_handles_host_with_no_open_ports_and_down_host():
    run = parse_nmap_xml(_fixture_text())
    down = run.hosts[2]
    assert down.status == "down"
    assert all(port.state != "open" for port in down.ports)
    assert down.ports == []


def test_handles_missing_optional_elements():
    minimal = (
        '<nmaprun scanner="nmap" version="7.94">'
        '<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>'
        "<ports/></host></nmaprun>"
    )
    run = parse_nmap_xml(minimal)
    assert len(run.hosts) == 1
    host = run.hosts[0]
    assert host.address == "127.0.0.1"
    assert host.hostnames == []
    assert host.ports == []
    assert host.best_os is None
    assert host.mac_address is None


@pytest.mark.parametrize("fraction", [0.2, 0.4, 0.6, 0.9])
def test_salvages_truncated_xml_without_raising(fraction: float):
    text = _fixture_text()
    truncated = text[: int(len(text) * fraction)]
    run = parse_nmap_xml(truncated)
    assert run.partial is True
    assert run.parse_error is not None


def test_truncated_xml_keeps_completed_hosts():
    text = _fixture_text()
    cut = text.index('<host starttime="1700000002"')
    run = parse_nmap_xml(text[:cut])
    assert run.partial is True
    assert len(run.hosts) >= 1
    assert run.hosts[0].address == "192.0.2.10"


def test_empty_output_is_reported_not_raised():
    run = parse_nmap_xml(b"")
    assert run.hosts == []
    assert run.partial is True
    assert run.parse_error == "XML output is empty"


def test_garbage_output_does_not_raise():
    run = parse_nmap_xml("this is not xml at all")
    assert run.partial is True
    assert run.hosts == []

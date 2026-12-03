"""Robust Nmap XML parser.

The parser treats Nmap XML as the primary structured data source (terminal
output is never parsed). It is defensive by design: every element is optional,
unknown elements are ignored and truncated / partially written XML (for example
when a scan is cancelled or times out) is salvaged instead of discarded.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
CWE_RE = re.compile(r"CWE-\d{1,4}", re.IGNORECASE)
_HOST_BLOCK_RE = re.compile(r"<host\b.*?</host>", re.DOTALL)

MAX_PORTS_PER_HOST = 5000
MAX_SCRIPT_OUTPUT_CHARS = 20000


@dataclass
class NmapService:
    name: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    extra_info: Optional[str] = None
    detection_method: Optional[str] = None
    confidence: Optional[int] = None
    cpes: List[str] = field(default_factory=list)
    tunnel: Optional[str] = None


@dataclass
class NmapScript:
    script_id: str
    output: Optional[str] = None
    elements: Dict[str, Any] = field(default_factory=dict)
    port: Optional[int] = None
    protocol: Optional[str] = None


@dataclass
class NmapPort:
    port: int
    protocol: str
    state: str
    reason: Optional[str] = None
    service: Optional[NmapService] = None
    scripts: List[NmapScript] = field(default_factory=list)


@dataclass
class NmapOsMatch:
    name: Optional[str] = None
    accuracy: Optional[int] = None
    family: Optional[str] = None
    vendor: Optional[str] = None
    os_type: Optional[str] = None
    cpes: List[str] = field(default_factory=list)


@dataclass
class NmapHost:
    address: str
    address_type: str = "ipv4"
    status: str = "unknown"
    status_reason: Optional[str] = None
    hostnames: List[str] = field(default_factory=list)
    mac_address: Optional[str] = None
    vendor: Optional[str] = None
    ports: List[NmapPort] = field(default_factory=list)
    os_matches: List[NmapOsMatch] = field(default_factory=list)
    scripts: List[NmapScript] = field(default_factory=list)
    extra_ports: Dict[str, int] = field(default_factory=dict)
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None

    @property
    def best_os(self) -> Optional[NmapOsMatch]:
        if not self.os_matches:
            return None
        return max(self.os_matches, key=lambda m: m.accuracy or 0)


@dataclass
class NmapRun:
    scanner_version: Optional[str] = None
    args: Optional[str] = None
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    elapsed_seconds: Optional[float] = None
    exit_status: Optional[str] = None
    hosts: List[NmapHost] = field(default_factory=list)
    partial: bool = False
    parse_error: Optional[str] = None


def _epoch_to_datetime(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _elements_to_dict(parent: ET.Element) -> Dict[str, Any]:
    """Convert an NSE structured element tree into nested plain Python data."""

    result: Dict[str, Any] = {}
    for child in parent:
        key = child.get("key") or child.tag
        if child.tag == "table":
            value: Any = _elements_to_dict(child)
        else:
            raw = (child.text or "").strip()
            extra = {k: v for k, v in child.attrib.items() if k != "key"}
            value = {"value": raw, **extra} if extra else raw

        if key in result:
            existing = result[key]
            if isinstance(existing, list):
                existing.append(value)
            else:
                result[key] = [existing, value]
        else:
            result[key] = value
    return result


def _parse_script(
    element: ET.Element, port: Optional[int], protocol: Optional[str]
) -> NmapScript:
    script_id = element.get("id") or "unknown"
    output = element.get("output")
    if output is not None:
        output = output[:MAX_SCRIPT_OUTPUT_CHARS]
    return NmapScript(
        script_id=script_id,
        output=output,
        elements=_elements_to_dict(element) if len(element) else {},
        port=port,
        protocol=protocol,
    )


def _parse_service(element: Optional[ET.Element]) -> Optional[NmapService]:
    if element is None:
        return None
    confidence_raw = element.get("conf")
    try:
        confidence = int(confidence_raw) if confidence_raw is not None else None
    except ValueError:
        confidence = None
    return NmapService(
        name=element.get("name") or None,
        product=element.get("product") or None,
        version=element.get("version") or None,
        extra_info=element.get("extrainfo") or None,
        detection_method=element.get("method") or None,
        confidence=confidence,
        cpes=[c.text.strip() for c in element.findall("cpe") if c.text],
        tunnel=element.get("tunnel") or None,
    )


def _parse_ports(host_element: ET.Element, host: NmapHost) -> None:
    ports_element = host_element.find("ports")
    if ports_element is None:
        return

    for extra in ports_element.findall("extraports"):
        state = extra.get("state") or "unknown"
        try:
            count = int(extra.get("count") or 0)
        except ValueError:
            count = 0
        host.extra_ports[state] = host.extra_ports.get(state, 0) + count

    for port_element in ports_element.findall("port"):
        if len(host.ports) >= MAX_PORTS_PER_HOST:
            break
        port_id = port_element.get("portid")
        try:
            port_number = int(port_id) if port_id is not None else 0
        except ValueError:
            continue
        protocol = port_element.get("protocol") or "tcp"
        state_element = port_element.find("state")
        state = state_element.get("state") if state_element is not None else "unknown"
        reason = state_element.get("reason") if state_element is not None else None
        port = NmapPort(
            port=port_number,
            protocol=protocol,
            state=state or "unknown",
            reason=reason,
            service=_parse_service(port_element.find("service")),
        )
        for script_element in port_element.findall("script"):
            port.scripts.append(_parse_script(script_element, port_number, protocol))
        host.ports.append(port)


def _parse_os(host_element: ET.Element, host: NmapHost) -> None:
    os_element = host_element.find("os")
    if os_element is None:
        return
    for match_element in os_element.findall("osmatch"):
        match = NmapOsMatch(name=match_element.get("name") or None)
        accuracy_raw = match_element.get("accuracy")
        try:
            match.accuracy = int(accuracy_raw) if accuracy_raw else None
        except ValueError:
            match.accuracy = None
        for os_class in match_element.findall("osclass"):
            match.family = match.family or os_class.get("osfamily") or None
            match.vendor = match.vendor or os_class.get("vendor") or None
            match.os_type = match.os_type or os_class.get("type") or None
            for cpe in os_class.findall("cpe"):
                if cpe.text and cpe.text.strip() not in match.cpes:
                    match.cpes.append(cpe.text.strip())
        host.os_matches.append(match)


def _parse_host(host_element: ET.Element) -> Optional[NmapHost]:
    address_element = host_element.find("address")
    if address_element is None:
        return None
    address = (address_element.get("addr") or "").strip()
    if not address:
        return None

    host = NmapHost(
        address=address,
        address_type=address_element.get("addrtype") or "ipv4",
        vendor=address_element.get("vendor") or None,
        started_at=_epoch_to_datetime(host_element.get("starttime")),
        finished_at=_epoch_to_datetime(host_element.get("endtime")),
    )
    if host.address_type == "mac":
        host.mac_address = address

    status_element = host_element.find("status")
    if status_element is not None:
        host.status = status_element.get("state") or "unknown"
        host.status_reason = status_element.get("reason") or None

    hostnames_element = host_element.find("hostnames")
    if hostnames_element is not None:
        for hostname in hostnames_element.findall("hostname"):
            name = (hostname.get("name") or "").strip()
            if name and name not in host.hostnames:
                host.hostnames.append(name)

    for extra_address in host_element.findall("address"):
        if extra_address.get("addrtype") == "mac":
            host.mac_address = extra_address.get("addr") or None
            host.vendor = extra_address.get("vendor") or host.vendor

    _parse_ports(host_element, host)
    _parse_os(host_element, host)

    hostscript_element = host_element.find("hostscript")
    if hostscript_element is not None:
        for script_element in hostscript_element.findall("script"):
            host.scripts.append(_parse_script(script_element, None, None))

    return host


def _parse_root(root: ET.Element, run: NmapRun) -> None:
    run.scanner_version = root.get("version") or None
    run.args = root.get("args") or None
    run.started_at = _epoch_to_datetime(root.get("start"))
    for host_element in root.findall("host"):
        host = _parse_host(host_element)
        if host is not None:
            run.hosts.append(host)

    runstats = root.find("runstats")
    if runstats is not None:
        finished = runstats.find("finished")
        if finished is not None:
            run.finished_at = _epoch_to_datetime(finished.get("time"))
            elapsed = finished.get("elapsed")
            try:
                run.elapsed_seconds = float(elapsed) if elapsed else None
            except ValueError:
                run.elapsed_seconds = None
            run.exit_status = finished.get("exit") or None


def _try_parse(xml_text: str) -> Optional[ET.Element]:
    try:
        return ET.fromstring(xml_text)
    except ET.ParseError:
        return None


def _salvage_partial(xml_text: str) -> Optional[ET.Element]:
    """Attempt to parse truncated XML produced by an interrupted scan."""

    # 1) Close the document after the last complete host element.
    last_host = xml_text.rfind("</host>")
    if last_host != -1:
        candidate = xml_text[: last_host + len("</host>")] + "</nmaprun>"
        root = _try_parse(candidate)
        if root is not None:
            return root

    # 2) Close the document after the last complete port element.
    last_port = xml_text.rfind("</port>")
    if last_port != -1:
        candidate = xml_text[: last_port + len("</port>")] + "</ports></host></nmaprun>"
        root = _try_parse(candidate)
        if root is not None:
            return root

    return None


def _parse_host_fragments(xml_text: str) -> List[NmapHost]:
    """Last-resort recovery: parse complete ``<host>`` blocks individually."""

    hosts: List[NmapHost] = []
    for block in _HOST_BLOCK_RE.findall(xml_text):
        root = _try_parse(f"<nmaprun>{block}</nmaprun>")
        if root is None:
            continue
        host = _parse_host(root.find("host"))
        if host is not None:
            hosts.append(host)
    return hosts


def parse_nmap_xml(raw: bytes | str) -> NmapRun:
    """Parse Nmap XML into structured data, tolerating truncated documents."""

    if isinstance(raw, bytes):
        xml_text = raw.decode("utf-8", errors="replace")
    else:
        xml_text = raw or ""

    run = NmapRun()
    if not xml_text.strip():
        run.partial = True
        run.parse_error = "XML output is empty"
        return run

    root = _try_parse(xml_text)
    if root is not None:
        _parse_root(root, run)
        return run

    root = _salvage_partial(xml_text)
    if root is not None:
        _parse_root(root, run)
        run.partial = True
        run.parse_error = "XML document was truncated; recovered complete results"
        return run

    run.hosts = _parse_host_fragments(xml_text)
    run.partial = True
    run.parse_error = "XML document could not be parsed; recovered host blocks only"
    return run

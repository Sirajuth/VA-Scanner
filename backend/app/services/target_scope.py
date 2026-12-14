"""Strict target validation and scan-scope control for Nmap jobs.

Target validation is always performed server-side (never trusted from the
frontend) and is enforced in two places: when a scan job is created and again
immediately before the Nmap process is executed by the worker.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Optional, Tuple
from urllib.parse import urlsplit

from app.config import settings
from app.services.validators import MAX_TARGET_LENGTH, classify_target

# Characters that must never appear in a scan target. They either enable shell
# metacharacter tricks, Nmap target-list expansion (",") or option injection.
FORBIDDEN_TARGET_CHARS = set(";|&$`<>\\'\"{}()[]*?!,=")


@dataclass(frozen=True)
class TargetScope:
    """Result of validating a scan target against the platform scope rules."""

    target: str
    kind: str
    ok: bool
    error: Optional[str] = None
    warnings: Tuple[str, ...] = field(default_factory=tuple)


def _reject_reason(text: str) -> Optional[str]:
    if not text:
        return "Target must not be blank"
    if len(text) > MAX_TARGET_LENGTH:
        return f"Target must be at most {MAX_TARGET_LENGTH} characters"
    if text.startswith("-"):
        return "Target must not start with '-' (option injection is not allowed)"
    if text.startswith("--"):
        return "Target must not start with '--'"
    for char in text:
        if char.isspace() or ord(char) < 32 or ord(char) == 127:
            return "Target must not contain whitespace or control characters"
        if char in FORBIDDEN_TARGET_CHARS:
            return f"Target contains a forbidden character: {char!r}"
    return None


def _is_public_range(network: ipaddress._BaseNetwork) -> bool:
    """Return True for ranges that are routable public internet address space.

    Loopback, link-local, multicast and the RFC1918 private ranges are treated as
    non-public. Documentation ranges (e.g. 198.51.100.0/24) are reserved for
    examples but are still public *address space*, so they intentionally trigger
    the authorization warning.
    """

    if network.is_loopback or network.is_link_local or network.is_multicast:
        return False
    if not network.is_global and _is_rfc1918(network):
        return False
    return True


def _is_rfc1918(network: ipaddress._BaseNetwork) -> bool:
    """Return True only for the three true RFC1918 private IPv4 blocks."""

    if network.version != 4:
        return False
    return any(
        network.subnet_of(ipaddress.ip_network(block))
        for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    )


def validate_nmap_target(
    value: str,
    *,
    max_cidr_hosts: Optional[int] = None,
    max_cidr_hosts_ipv6: Optional[int] = None,
) -> TargetScope:
    """Validate a single Nmap target and enforce the configured scope limits."""

    ipv4_limit = (
        int(max_cidr_hosts)
        if max_cidr_hosts is not None
        else int(settings.NMAP_MAX_CIDR_HOSTS)
    )
    ipv6_limit = (
        int(max_cidr_hosts_ipv6)
        if max_cidr_hosts_ipv6 is not None
        else int(settings.NMAP_MAX_CIDR_HOSTS_IPV6)
    )

    text = (value or "").strip()
    # A URL identifier (web application asset) is normalised to its host before the
    # generic character checks, because URLs legitimately contain '?', '&', '=' etc.
    if "://" in text:
        try:
            parsed = urlsplit(text)
        except ValueError:
            return TargetScope(text, "url", False, "Target URL could not be parsed")
        host = (parsed.hostname or "").strip()
        if not host:
            return TargetScope(text, "url", False, "Target URL has no host component")
        host_kind, host_ok, host_message = classify_target(host)
        if not host_ok or host_kind == "url":
            return TargetScope(text, "url", False, host_message or "Invalid host")
        return TargetScope(
            target=host,
            kind=host_kind,
            ok=True,
            warnings=(f"URL target normalised to host '{host}' for Nmap.",),
        )

    reason = _reject_reason(text)
    if reason:
        return TargetScope(target=text, kind="invalid", ok=False, error=reason)

    kind, ok, message = classify_target(text)
    if not ok:
        return TargetScope(text, kind, False, message)

    if kind == "cidr":
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return TargetScope(text, kind, False, "Target must be a valid CIDR network")
        limit = ipv6_limit if network.version == 6 else ipv4_limit
        if network.num_addresses > limit:
            return TargetScope(
                text,
                kind,
                False,
                (
                    f"CIDR block '{text}' selects {network.num_addresses} addresses, "
                    f"which exceeds the configured maximum of {limit}."
                ),
            )
        warnings = ()
        if _is_public_range(network):
            warnings = (
                "Target is a public network range; only scan it if you are explicitly "
                "authorized.",
            )
        return TargetScope(target=text, kind=kind, ok=True, warnings=warnings)

    return TargetScope(target=text, kind=kind, ok=True)


def target_is_scannable(value: str) -> bool:
    """Convenience boolean wrapper used by API validation."""

    return validate_nmap_target(value).ok


def validate_web_scan_target(value: str) -> TargetScope:
    """Validate a target for an HTTP scanner (Nuclei), preserving URL detail.

    Unlike :func:`validate_nmap_target`, a URL keeps its scheme, host, port and
    path: Nuclei is an HTTP scanner and must receive the full URL, not a bare
    hostname. The same strict character, option-injection and host validation
    still applies, and anything that is not ``http``/``https`` (or a bare host
    that defaults to HTTPS) is rejected so a scheme like ``gopher://`` is never
    handed to the scanner.
    """

    text = (value or "").strip()
    if "://" not in text:
        # Reuse the host/IP/CIDR checks; Nuclei will infer https for a host.
        return validate_nmap_target(text)

    # A URL legitimately contains '?', '&', '=' etc., so only the checks that
    # matter for injecting into an argv list apply -- exactly as the Nmap URL
    # branch does before it normalises to a host.
    if not text:
        return TargetScope(text, "url", False, "Target must not be blank")
    if len(text) > MAX_TARGET_LENGTH:
        return TargetScope(
            text, "url", False, f"Target must be at most {MAX_TARGET_LENGTH} characters"
        )
    if text.startswith("-"):
        return TargetScope(
            text, "url", False, "Target must not start with '-' (option injection is not allowed)"
        )
    for char in text:
        if char.isspace() or ord(char) < 32 or ord(char) == 127:
            return TargetScope(
                text, "url", False, "Target must not contain whitespace or control characters"
            )
    try:
        parsed = urlsplit(text)
    except ValueError:
        return TargetScope(text, "url", False, "Target URL could not be parsed")
    if parsed.scheme.lower() not in ("http", "https"):
        return TargetScope(
            text,
            "url",
            False,
            f"Unsupported URL scheme '{parsed.scheme}': only http and https are allowed",
        )
    host = (parsed.hostname or "").strip()
    if not host:
        return TargetScope(text, "url", False, "Target URL has no host component")
    host_kind, host_ok, host_message = classify_target(host)
    if not host_ok or host_kind == "url":
        return TargetScope(text, "url", False, host_message or "Invalid host")

    warnings = ()
    # SSRF: never hand a cloud-metadata / link-local / unspecified address to an
    # HTTP scanner. Loopback stays allowed (authorized local lab target).
    try:
        import ipaddress

        ip = ipaddress.ip_address(host)
        if ip.is_link_local or ip.is_unspecified:
            return TargetScope(
                text, "url", False, "Link-local/metadata targets are not allowed"
            )
    except ValueError:
        pass
    return TargetScope(target=text, kind="url", ok=True, warnings=warnings)


def describe_scope_limits() -> dict:
    """Return the currently enforced scope limits (surfaced by the API)."""

    return {
        "max_target_length": MAX_TARGET_LENGTH,
        "max_cidr_hosts_ipv4": int(settings.NMAP_MAX_CIDR_HOSTS),
        "max_cidr_hosts_ipv6": int(settings.NMAP_MAX_CIDR_HOSTS_IPV6),
        "forbidden_characters": "".join(sorted(FORBIDDEN_TARGET_CHARS)),
        "allowed_target_types": ["ipv4", "ipv6", "cidr", "hostname", "url"],
    }

"""Target and asset-information validation helpers.

These helpers intentionally use the Python standard library only so that they are
easy to test without a running database. They perform *syntax* validation, not
authorization or reachability checks: private/loopback addresses are valid scan
targets because the platform is used for authorized assessments.
"""

import ipaddress
import re
from urllib.parse import urlsplit

MAX_TARGET_LENGTH = 1024


def canonical_target_key(value: str) -> str:
    """Return the canonical key used for campaign-target uniqueness.

    ``uq_campaign_targets_campaign_target`` enforces uniqueness on
    ``(campaign_id, lower(trim(target)))``; all duplicate detection must use
    exactly that canonicalization.
    """

    return (value or "").strip().lower()

_HOST_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_IPV4_SHAPE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_FORBIDDEN_URL_CHARS = set('<>"{}|\\^`%')


def is_valid_ipv4(value: str) -> bool:
    """Return True if value is an IPv4 address."""

    if not _IPV4_SHAPE.match(value):
        return False
    try:
        ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return False
    return True


def is_valid_ipv6(value: str) -> bool:
    """Return True if value is an IPv6 address."""

    if ":" not in value:
        return False
    try:
        ipaddress.IPv6Address(value)
    except (ipaddress.AddressValueError, ValueError):
        return False
    return True


def is_valid_cidr(value: str) -> bool:
    """Return True if value is an IPv4/IPv6 network in CIDR notation."""

    if value.count("/") != 1:
        return False
    try:
        ipaddress.ip_network(value, strict=False)
    except (ipaddress.AddressValueError, ValueError):
        return False
    return True


def is_valid_hostname(value: str) -> bool:
    """Validate a DNS-style hostname (letters, digits, hyphens, dots)."""

    if not value or len(value) > 253 or value.endswith("."):
        return False
    if ":" in value:
        return is_valid_ipv6(value)
    return all(_HOST_LABEL.fullmatch(label) for label in value.split("."))


def is_valid_url(value: str) -> bool:
    """Validate an http/https URL, rejecting credentials and unsafe characters."""

    if not value or len(value) > MAX_TARGET_LENGTH:
        return False
    if any(ch.isspace() or ord(ch) < 32 for ch in value):
        return False
    candidate = value if _SCHEME.match(value) else "https://" + value
    try:
        parsed = urlsplit(candidate)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False
        if any(ch in _FORBIDDEN_URL_CHARS for ch in parsed.netloc):
            return False
        if parsed.username or parsed.password:
            return False
        parsed.port
        return is_valid_hostname(parsed.hostname or "")
    except (ValueError, UnicodeDecodeError):
        return False


def classify_target(value: str) -> tuple[str, bool, str]:
    """Classify a target, returning (kind, ok, error_message)."""

    text = (value or "").strip()
    if not text:
        return "hostname", False, "Target must not be blank"
    if len(text) > MAX_TARGET_LENGTH:
        return (
            "hostname",
            False,
            "Target must be at most 1024 characters",
        )
    if any(ch.isspace() or ord(ch) < 32 for ch in text):
        return "hostname", False, "Target must not contain whitespace or control characters"

    if "://" in text or text.lower().startswith(("http:", "https:")):
        if is_valid_url(text):
            return "url", True, ""
        return "url", False, "Target must be a valid http:// or https:// URL"
    if "/" in text:
        valid = is_valid_cidr(text)
        return "cidr", valid, "" if valid else "Target must be a valid CIDR or IP address"
    if ":" in text:
        valid = is_valid_ipv6(text)
        return "ip", valid, "" if valid else "Target must be a valid IP address"
    if _IPV4_SHAPE.match(text):
        valid = is_valid_ipv4(text)
        return "ip", valid, "" if valid else "Target must be a valid IP address"
    valid = is_valid_hostname(text)
    return (
        "hostname",
        valid,
        "" if valid else "Target must be a valid hostname or IP address",
    )


def validate_target_info(value: str, asset_type: str) -> tuple[bool, str]:
    """Validate a target against syntax and its asset type semantics."""

    kind, ok, message = classify_target(value)
    if not ok:
        return False, message
    allowed_types: dict[str, set[str]] = {
        "host": {"hostname", "ip"},
        "network": {"hostname", "ip", "cidr"},
        "web_application": {"url", "hostname", "ip"},
        "domain": {"hostname"},
        "ip_range": {"ip", "cidr"},
        # Campaign assessment types must agree with the central scanner
        # classification: domains are web applications by default, while
        # host/network campaigns accept only IP and CIDR/network targets.
        "host_network": {"ip", "cidr"},
        "web_application": {"url", "hostname"},
        "combined": {"url", "hostname", "ip", "cidr"},
    }
    allowed = allowed_types.get(asset_type, set())
    if kind not in allowed:
        return False, f"Target is not valid for asset type '{asset_type}'"
    return True, ""
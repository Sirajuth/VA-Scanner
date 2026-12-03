"""URL scope validation for ZAP web-application targets.

ZAP crawls and attacks whole web applications, so a URL target carries far more
scope risk than a single host: the spider discovers many endpoints and the
active scanner sends attack payloads to each of them. This module provides the
strict, server-side URL validation and per-URL scope checks used by the ZAP
service. It reuses the existing target classification for the host component
and adds web-specific protections:

* Only ``http`` / ``https`` URLs are accepted (no file:, gopher:, ftp:, etc.).
* Cloud-metadata and link-local addresses are always rejected (SSRF).
* The validated target is normalised to an (scheme, host, port) scope triple
  used to police every discovered/redirected URL.
* Option injection and shell metacharacters are rejected.
"""

from __future__ import annotations

import socket
import ipaddress
from dataclasses import dataclass
from typing import Optional, Tuple
from urllib.parse import urlsplit

from app.services.validators import classify_target

FORBIDDEN_URL_CHARS = set('<>"{}|\\^`%')

DEFAULT_PORTS = {"http": 80, "https": 443}

# Hostnames that must never be fetched server-side for an OpenAPI document.
_LOCAL_HOSTNAMES = {"localhost", "localhost.localdomain", "host.docker.internal",
                    "gateway.docker.internal", "metadata", "metadata.google.internal"}


@dataclass(frozen=True)
class UrlScope:
    """A validated web target scope."""

    url: str
    scheme: str
    host: str
    port: int
    ok: bool
    error: Optional[str] = None


def _reject_reason(text: str) -> Optional[str]:
    if not text:
        return "Target URL must not be blank"
    if len(text) > 1024:
        return "Target URL must be at most 1024 characters"
    if text.startswith("-") or text.startswith("--"):
        return "Target URL must not start with '-' (option injection is not allowed)"
    for char in text:
        if char.isspace() or ord(char) < 32 or ord(char) == 127:
            return "Target URL must not contain whitespace or control characters"
    return None


def _is_metadata_or_local(host: str) -> bool:
    """Return True for cloud-metadata / link-local / unspecified addresses."""

    try:
        ip = ipaddress.ip_address(host)
    except (ValueError, TypeError):
        return False

    # IPv4-mapped IPv6 (e.g. ::ffff:169.254.169.254) must be evaluated as its
    # embedded IPv4 address so metadata/link-local can never be smuggled in.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    # Cloud-metadata / link-local range (AWS/Azure/GCP/Alibaba metadata is
    # 169.254.x.x) is a hard block. Link-local is NEVER an acceptable ZAP target
    # because it is the metadata range.
    if ip.is_link_local:
        return True
    if ip.is_unspecified or ip.is_reserved:
        return True
    # Loopback (127.0.0.1) IS a legitimate authorized local scan target and is
    # allowed to fall through.
    return False


def validate_web_target(value: str) -> UrlScope:
    """Validate an authorized web-application URL and derive its scope."""

    text = (value or "").strip()
    reason = _reject_reason(text)
    if reason:
        return UrlScope(text, "", "", 0, False, reason)

    # Reject credentials embedded in the URL.
    if "://" not in text:
        return UrlScope(text, "", "", 0, False, "Target must be an absolute http:// or https:// URL")

    try:
        parsed = urlsplit(text)
    except ValueError:
        return UrlScope(text, "", "", 0, False, "Target URL could not be parsed")

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return UrlScope(text, scheme, "", 0, False, f"Unsupported URL scheme '{scheme or '(none)'}'")

    host = (parsed.hostname or "").strip()
    if not host:
        return UrlScope(text, scheme, "", 0, False, "Target URL has no host component")

    # Reject shell metacharacters / option injection in the host + netloc.
    if any(ch in FORBIDDEN_URL_CHARS for ch in parsed.netloc):
        return UrlScope(text, scheme, host, 0, False, "Target URL contains forbidden characters")
    if parsed.username or parsed.password:
        return UrlScope(text, scheme, host, 0, False, "Credentials must not be embedded in the target URL")

    # Cloud-metadata / link-local protection (SSRF hard block).
    if _is_metadata_or_local(host):
        return UrlScope(text, scheme, host, 0, False, "Cloud metadata and link-local addresses are not permitted targets")

    # Host syntax validation (reuses the existing Phase 4 classifier).
    host_kind, host_ok, host_message = classify_target(host)
    if not host_ok or host_kind == "url" or host_kind == "cidr":
        return UrlScope(text, scheme, host, 0, False, host_message or "Invalid target host")

    try:
        port = parsed.port
    except ValueError:
        return UrlScope(text, scheme, host, 0, False, "Target URL has an invalid port")
    if port is None:
        port = DEFAULT_PORTS.get(scheme, 0)
    if port is not None and not (0 < int(port) < 65536):
        return UrlScope(text, scheme, host, int(port or 0), False, "Target URL has an out-of-range port")

    return UrlScope(url=text, scheme=scheme, host=host, port=int(port or 0), ok=True)


def _host_in_scope(candidate_host: str, scope_host: str) -> bool:
    """Return True when a candidate host is exactly the scoped host."""

    # Exact match only by default. This deliberately does NOT allow unrestricted
    # subdomain discovery: each additional approved host must be explicit.
    return candidate_host.strip().lower() == scope_host.strip().lower()


def url_in_scope(candidate: str, scope: UrlScope) -> Tuple[bool, Optional[str]]:
    """Validate that a discovered/redirected URL stays within ``scope``.

    Prevents redirect- and spider-driven scope escape. Returns (ok, reason).
    """

    text = (candidate or "").strip()
    if not text:
        return False, "Empty URL"
    if "://" not in text:
        return False, "URL is not absolute"
    try:
        parsed = urlsplit(text)
    except ValueError:
        return False, "URL could not be parsed"
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False, f"Unsupported URL scheme '{scheme}'"
    host = (parsed.hostname or "").strip()
    if not host:
        return False, "URL has no host"
    if _is_metadata_or_local(host):
        return False, "URL points at cloud metadata / link-local address"
    if not _host_in_scope(host, scope.host):
        return False, f"URL host '{host}' is outside the authorized target scope ('{scope.host}')"
    return True, None


def describe_web_scope(scope: UrlScope) -> dict:
    return {
        "url": scope.url,
        "scheme": scope.scheme,
        "host": scope.host,
        "port": scope.port,
        "note": (
            "Crawling and active scanning are restricted to the authorized host. "
            "Redirects that escape this host are rejected."
        ),
    }


def _is_private_or_internal_ip(host: str) -> bool:
    """Return True for any non-public IP (loopback/private/reserved/link-local)."""

    try:
        ip = ipaddress.ip_address(host)
    except (ValueError, TypeError):
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_unspecified
        or ip.is_multicast
    )


def _all_resolved_ips_private(host: str) -> Optional[bool]:
    """Resolve a hostname and return True if ANY address is non-public.

    Returns ``None`` when DNS resolution fails entirely (no addresses), so the
    caller can decide whether to fail open (scan *targets*) or closed (SSRF).
    """

    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, OSError, UnicodeError):
        return None
    if not infos:
        return None
    for info in infos:
        addr = info[4][0]
        if _is_private_or_internal_ip(addr):
            return True
    return False


def validate_openapi_document_url(value: str) -> UrlScope:
    """Validate an OpenAPI document URL fetched server-side (strict SSRF guard).

    The OpenAPI document is fetched by ZAP on demand, so it is a classic SSRF
    vector. Unlike a scan *target* (where loopback/private addresses are
    legitimate authorized targets), an OpenAPI document must never be fetched
    from internal infrastructure, cloud metadata, or loopback services such as
    Redis/Postgres/metadata endpoints. Only public http(s) URLs are accepted.
    """

    scope = validate_web_target(value)
    if not scope.ok:
        return scope
    host = scope.host
    if _is_private_or_internal_ip(host):
        return UrlScope(
            value,
            scope.scheme,
            host,
            scope.port,
            False,
            "OpenAPI document URLs must not point at internal, private, loopback "
            "or cloud-metadata infrastructure",
        )
    # Block well-known local/internal hostnames by name.
    if host.lower() in _LOCAL_HOSTNAMES:
        return UrlScope(
            value, scope.scheme, host, scope.port, False,
            "OpenAPI document URLs must not point at local/internal hostnames",
        )
    # Block obvious internal service hostnames even when they resolve publicly.
    lowered = host.lower()
    internal_suffixes = (
        ".internal",
        ".local",
        ".localdomain",
        ".svc",
        ".svc.cluster.local",
        ".cluster.local",
    )
    if any(lowered == s.lstrip(".") or lowered.endswith(s) for s in internal_suffixes):
        return UrlScope(
            value,
            scope.scheme,
            host,
            scope.port,
            False,
            "OpenAPI document URLs must not point at internal service domains",
        )
    # Resolve DNS and reject if any resolved address is internal/private/loopback.
    # This is the authoritative SSRF control: it blocks internal Docker service
    # names (postgres, redis, zap) and loopback aliases that are only reachable
    # on the internal network. A host that cannot be resolved is rejected (fail
    # closed) because it cannot be a legitimate public OpenAPI document host.
    resolved_private = _all_resolved_ips_private(host)
    if resolved_private is None:
        return UrlScope(
            value, scope.scheme, host, scope.port, False,
            "OpenAPI document URL host could not be resolved to a public address",
        )
    if resolved_private:
        return UrlScope(
            value, scope.scheme, host, scope.port, False,
            "OpenAPI document URL resolves to an internal/private address",
        )
    return scope
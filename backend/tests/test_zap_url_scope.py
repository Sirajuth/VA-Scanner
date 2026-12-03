"""Security tests for ZAP web-target URL scope validation (SSRF / injection)."""

import pytest

from app.services.zap_url_scope import (
    url_in_scope,
    validate_web_target,
)


def _scope(url: str):
    return validate_web_target(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:8080",
        "https://example.com",
        "http://127.0.0.1:3000/app",
        "https://app.internal.corp:8443/",
    ],
)
def test_valid_web_targets(url):
    scope = _scope(url)
    assert scope.ok, scope.error
    assert scope.scheme in ("http", "https")
    assert scope.host


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",  # AWS metadata
        "http://169.254.169.254/",
        "http://[::ffff:169.254.169.254]/",  # IPv4-mapped metadata
        "file:///etc/passwd",
        "gopher://127.0.0.1:70/",
        "ftp://example.com/",
        "http://user:pass@example.com/",
        "http://example.com/ -oG /tmp/x",  # whitespace / option-ish
        "not a url",
        "",
    ],
)
def test_invalid_or_dangerous_targets_rejected(url):
    scope = _scope(url)
    assert not scope.ok


def test_metadata_addresses_always_rejected():
    # The AWS/Azure/GCP metadata range (169.254.0.0/16) is link-local and is a
    # hard block, including via its IPv4-mapped IPv6 form.
    assert not _scope("http://169.254.169.254/latest/meta-data/").ok
    assert not _scope("http://169.254.169.254/").ok
    assert not _scope("http://[::ffff:169.254.169.254]/").ok


def test_scheme_normalised_lowercase():
    scope = _scope("HTTPS://Example.COM/")
    assert scope.ok
    assert scope.scheme == "https"


def test_port_defaults():
    http_scope = _scope("http://example.com/")
    assert http_scope.port == 80
    https_scope = _scope("https://example.com/")
    assert https_scope.port == 443


def test_explicit_port_preserved():
    scope = _scope("http://example.com:8081/app")
    assert scope.ok
    assert scope.port == 8081


def test_invalid_port_rejected():
    scope = _scope("http://example.com:99999/")
    assert not scope.ok


def test_url_in_scope_exact_host():
    scope = _scope("http://example.com/")
    assert scope.ok
    ok, reason = url_in_scope("http://example.com/page?a=b", scope)
    assert ok, reason
    ok, _reason = url_in_scope("https://example.com/other", scope)
    assert ok


def test_url_in_scope_rejects_foreign_host():
    scope = _scope("http://example.com/")
    ok, reason = url_in_scope("http://evil.com/path", scope)
    assert not ok
    assert "outside the authorized target scope" in (reason or "")


def test_url_in_scope_rejects_subdomain_escape():
    """Unrestricted subdomain discovery must not silently pass scope."""
    scope = _scope("http://example.com/")
    ok, reason = url_in_scope("http://admin.example.com/", scope)
    assert not ok


def test_url_in_scope_rejects_metadata_redirect():
    scope = _scope("http://example.com/")
    ok, reason = url_in_scope("http://169.254.169.254/latest/meta-data/", scope)
    assert not ok


def test_url_in_scope_rejects_non_http_scheme():
    scope = _scope("http://example.com/")
    ok, reason = url_in_scope("file:///etc/passwd", scope)
    assert not ok


def test_url_in_scope_rejects_blank():
    scope = _scope("http://example.com/")
    ok, _reason = url_in_scope("", scope)
    assert not ok
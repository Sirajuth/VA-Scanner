"""Tests for strict scan target validation and scope control."""

import pytest

from app.services.target_scope import target_is_scannable, validate_nmap_target


@pytest.mark.parametrize(
    "value,kind",
    [
        ("127.0.0.1", "ip"),
        ("192.168.1.10", "ip"),
        ("::1", "ip"),
        ("localhost", "hostname"),
        ("web.example.test", "hostname"),
        ("10.0.0.0/24", "cidr"),
        ("192.168.1.0/30", "cidr"),
    ],
)
def test_valid_targets(value: str, kind: str) -> None:
    scope = validate_nmap_target(value)
    assert scope.ok, scope.error
    assert scope.kind == kind
    assert scope.target == value


def test_url_target_is_normalised_to_host() -> None:
    scope = validate_nmap_target("https://web.example.test/login?x=1")
    assert scope.ok
    assert scope.target == "web.example.test"
    assert scope.kind == "hostname"
    assert scope.warnings


@pytest.mark.parametrize(
    "value",
    [
        "-oN/tmp/pwned",
        "--script=evil",
        "127.0.0.1; rm -rf /",
        "127.0.0.1 -p 1-65535",
        "$(id)",
        "`id`",
        "127.0.0.1,192.168.0.1",
        "127.0.0.1|cat /etc/passwd",
        "10.0.0.0/8",
        "0.0.0.0/0",
        "2001:db8::/32",
        "",
        "   ",
        "http://",
        "not a valid host!",
        "a" * 1100,
    ],
)
def test_invalid_or_out_of_scope_targets_are_rejected(value: str) -> None:
    scope = validate_nmap_target(value)
    assert not scope.ok
    assert scope.error
    assert not target_is_scannable(value)


def test_cidr_limit_is_configurable() -> None:
    assert validate_nmap_target("10.0.0.0/24").ok
    assert not validate_nmap_target("10.0.0.0/24", max_cidr_hosts=128).ok
    assert validate_nmap_target("10.0.0.0/24", max_cidr_hosts=256).ok


def test_public_cidr_produces_authorization_warning() -> None:
    scope = validate_nmap_target("198.51.100.0/28")
    assert scope.ok
    assert any("authorized" in warning.lower() for warning in scope.warnings)

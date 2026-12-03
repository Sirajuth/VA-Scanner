"""Unit tests for the version-aware matching engine."""

import pytest

from app.services.version_matching import (
    compare_versions,
    is_version_in_range,
    parse_cpe,
    cpe_matches,
    matches_affected_product,
    DetectedProduct,
    VersionRange,
    AssessmentStatus,
    normalize_product_name,
)


class TestCompareVersions:
    def test_semver_exact_match(self):
        assert compare_versions("1.2.3", "1.2.3", "semver") == 0

    def test_semver_patch_boundary_inclusive(self):
        assert compare_versions("1.2.3", "1.2.4", "semver") == -1
        assert compare_versions("1.2.4", "1.2.3", "semver") == 1

    def test_semver_naive_string_comparison_correct(self):
        # Classic lexicographic trap: "1.10" < "1.9" as strings, but 1.10 > 1.9 semantically
        assert compare_versions("1.9", "1.10", "semver") == -1
        assert compare_versions("1.10", "1.9", "semver") == 1

    def test_semver_missing_patch_defaults_to_zero(self):
        assert compare_versions("1.2", "1.2.0", "semver") == 0

    def test_pep440_rc_precedes_release(self):
        assert compare_versions("1.0.0rc1", "1.0.0", "python") == -1

    def test_pep440_dev_precedes_rc(self):
        assert compare_versions("1.0.0.dev5", "1.0.0rc1", "python") == -1

    def test_pep440_post_follows_release(self):
        assert compare_versions("1.0.0.post1", "1.0.0", "python") == 1

    def test_debian_revision_matters(self):
        assert compare_versions("1.2.3-1", "1.2.3-2", "debian") == -1

    def test_debian_same_upstream_diff_revision(self):
        assert compare_versions("1.0-1ubuntu1", "1.0-1ubuntu2", "debian") == -1

    def test_rpm_release_comparison(self):
        assert compare_versions("1.0-1.el8", "1.0-2.el8", "rpm") == -1

    def test_unparseable_falls_back_to_string(self):
        # Equal strings -> 0; different -> consistent ordering
        assert compare_versions("abc", "abc", "semver") == 0


class TestVersionRange:
    def test_start_including_boundary(self):
        rng = VersionRange(version_start_including="1.0.0", version_end_including="2.0.0")
        assert is_version_in_range("1.0.0", rng) is True
        assert is_version_in_range("1.5.0", rng) is True
        assert is_version_in_range("2.0.0", rng) is True
        assert is_version_in_range("0.9.9", rng) is False
        assert is_version_in_range("2.0.1", rng) is False

    def test_start_excluding_boundary(self):
        rng = VersionRange(version_start_excluding="1.0.0", version_end_including="2.0.0")
        assert is_version_in_range("1.0.0", rng) is False
        assert is_version_in_range("1.0.1", rng) is True

    def test_end_excluding_boundary(self):
        rng = VersionRange(version_start_including="1.0.0", version_end_excluding="2.0.0")
        assert is_version_in_range("2.0.0", rng) is False
        assert is_version_in_range("1.9.9", rng) is True

    def test_end_including_boundary(self):
        rng = VersionRange(version_start_including="1.0.0", version_end_including="2.0.0")
        assert is_version_in_range("2.0.0", rng) is True

    def test_missing_detected_version(self):
        rng = VersionRange(version_start_including="1.0.0")
        assert is_version_in_range("", rng) is False

    def test_no_bounds_matches_everything(self):
        rng = VersionRange()
        assert is_version_in_range("5.5.5", rng) is True


class TestCPE:
    def test_parse_valid_cpe(self):
        cpe = parse_cpe("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
        assert cpe is not None
        assert cpe["vendor"] == "apache"
        assert cpe["product"] == "http_server"
        assert cpe["version"] == "2.4.49"

    def test_parse_invalid_cpe(self):
        assert parse_cpe("not a cpe") is None
        assert parse_cpe("") is None

    def test_cpe_matches_vendor_product(self):
        detected = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
        criteria = "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*"
        assert cpe_matches(detected, criteria) is True

    def test_cpe_mismatch_product(self):
        detected = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
        criteria = "cpe:2.3:a:nginx:http_server:*:*:*:*:*:*:*"
        assert cpe_matches(detected, criteria) is False

    def test_cpe_version_mismatch(self):
        detected = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
        criteria = "cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*"
        assert cpe_matches(detected, criteria) is False

    def test_cpe_ignore_version(self):
        detected = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
        criteria = "cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*"
        assert cpe_matches(detected, criteria, ignore_version=True) is True

    def test_normalize_product_name(self):
        assert normalize_product_name("Apache") == "apache"
        # Separators (spaces, hyphens, underscores) are unified for matching.
        assert normalize_product_name(" HTTP Server ") == "http_server"
        assert normalize_product_name("http-server") == "http_server"
        assert normalize_product_name("HTTP_Server") == "http_server"
        assert normalize_product_name("") == ""


class TestAffectedProductMatching:
    def test_exact_version_confirmed_affected(self):
        detected = DetectedProduct(vendor="apache", product="http_server", version="2.4.49")
        affected = {
            "vendor": "apache",
            "product": "http_server",
            "version": "2.4.49",
        }
        result = matches_affected_product(detected, affected)
        assert result.status == AssessmentStatus.CONFIRMED_AFFECTED
        assert result.confidence == "high"

    def test_version_range_confirmed_affected(self):
        detected = DetectedProduct(vendor="apache", product="http_server", version="2.4.49")
        affected = {
            "vendor": "apache",
            "product": "http_server",
            "version_start_including": "2.4.0",
            "version_end_excluding": "2.4.51",
        }
        result = matches_affected_product(detected, affected)
        assert result.status == AssessmentStatus.CONFIRMED_AFFECTED

    def test_version_outside_range_not_affected(self):
        detected = DetectedProduct(vendor="apache", product="http_server", version="2.4.51")
        affected = {
            "vendor": "apache",
            "product": "http_server",
            "version_start_including": "2.4.0",
            "version_end_excluding": "2.4.51",
        }
        result = matches_affected_product(detected, affected)
        assert result.status == AssessmentStatus.NOT_AFFECTED

    def test_missing_version_is_potentially_affected(self):
        # A product match with no version must never be confirmed_affected
        detected = DetectedProduct(vendor="apache", product="http_server", version=None)
        affected = {"vendor": "apache", "product": "http_server"}
        result = matches_affected_product(detected, affected)
        assert result.status in (AssessmentStatus.POTENTIALLY_AFFECTED, AssessmentStatus.UNKNOWN)
        assert result.status != AssessmentStatus.CONFIRMED_AFFECTED

    def test_missing_version_with_range_is_potentially(self):
        detected = DetectedProduct(vendor="apache", product="http_server", version=None)
        affected = {
            "vendor": "apache",
            "product": "http_server",
            "version_start_including": "2.4.0",
            "version_end_excluding": "2.4.51",
        }
        result = matches_affected_product(detected, affected)
        assert result.status == AssessmentStatus.POTENTIALLY_AFFECTED
        assert result.status != AssessmentStatus.CONFIRMED_AFFECTED

    def test_no_product_match_is_not_affected(self):
        detected = DetectedProduct(vendor="nginx", product="nginx", version="1.20")
        affected = {"vendor": "apache", "product": "http_server"}
        result = matches_affected_product(detected, affected)
        assert result.status == AssessmentStatus.NOT_AFFECTED

    def test_generic_banner_insufficient(self):
        # A generic product name alone with no version must not be confirmed
        detected = DetectedProduct(product="http_server", version=None)
        affected = {"product": "http_server", "version_start_including": "2.4.0"}
        result = matches_affected_product(detected, affected)
        assert result.status != AssessmentStatus.CONFIRMED_AFFECTED

    def test_ambiguous_alias_not_confirmed(self):
        # Product match but version missing -> never confirmed
        detected = DetectedProduct(product="httpd", version=None)
        affected = {"product": "http_server"}
        result = matches_affected_product(detected, affected)
        assert result.status != AssessmentStatus.CONFIRMED_AFFECTED

    def test_case_insensitive_product_match(self):
        detected = DetectedProduct(vendor="Apache", product="HTTP_Server", version="2.4.49")
        affected = {"vendor": "apache", "product": "http_server", "version": "2.4.49"}
        result = matches_affected_product(detected, affected)
        assert result.status == AssessmentStatus.CONFIRMED_AFFECTED

    def test_cpe_match_confirms(self):
        detected = DetectedProduct(
            cpe="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
        )
        affected = {
            "vendor": "apache",
            "product": "http_server",
            "cpe_identifier": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        }
        result = matches_affected_product(detected, affected)
        assert result.status == AssessmentStatus.CONFIRMED_AFFECTED

    def test_no_range_and_version_present_potentially(self):
        # Product matches but intelligence has no range: cannot confirm
        detected = DetectedProduct(vendor="apache", product="http_server", version="2.4.49")
        affected = {"vendor": "apache", "product": "http_server"}
        result = matches_affected_product(detected, affected)
        assert result.status == AssessmentStatus.POTENTIALLY_AFFECTED
        assert result.status != AssessmentStatus.CONFIRMED_AFFECTED

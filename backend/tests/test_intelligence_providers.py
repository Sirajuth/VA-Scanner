"""Unit tests for intelligence provider adapters (fixtures only, no live calls)."""

import json
from datetime import datetime

import pytest

from app.services.intelligence_providers import (
    NvdProvider,
    KevProvider,
    EpssProvider,
    CweProvider,
    normalize_cwe_id,
    validate_cve_id,
    normalize_cve_id,
    _severity_from_cvss,
    _RateLimiter,
    ProviderError,
)


class TestCveValidation:
    def test_valid_cve_ids(self):
        assert validate_cve_id("CVE-2021-44228") is True
        assert validate_cve_id("CVE-2023-0001") is True
        assert validate_cve_id("CVE-1999-9999") is True

    def test_invalid_cve_ids(self):
        assert validate_cve_id("") is False
        assert validate_cve_id(None) is False
        assert validate_cve_id("not-a-cve") is False
        assert validate_cve_id("CVE-21-44228") is False   # year too short
        assert validate_cve_id("cve-2021-44228") is False  # lowercase rejected
        assert validate_cve_id("CVE-2021-442") is False    # seq too short

    def test_normalize_cve_id(self):
        assert normalize_cve_id("cve-2021-44228") == "CVE-2021-44228"
        assert normalize_cve_id("  CVE-2021-44228  ") == "CVE-2021-44228"
        assert normalize_cve_id("invalid") is None


class TestSeverityMapping:
    def test_severity_thresholds(self):
        assert _severity_from_cvss(9.5) == "critical"
        assert _severity_from_cvss(7.5) == "high"
        assert _severity_from_cvss(5.0) == "medium"
        assert _severity_from_cvss(2.0) == "low"
        assert _severity_from_cvss(0.0) == "none"
        assert _severity_from_cvss(None) is None


class TestNvdParsing:
    def _sample_vuln(self):
        # Mirrors the real NVD CVE API 2.0 shape: metrics, weaknesses,
        # configurations and references are nested INSIDE the `cve` object.
        return {
            "cve": {
                "id": "CVE-2021-44228",
                "descriptions": [
                    {"lang": "en", "value": "Apache Log4j2 JNDI RCE"},
                ],
                "published": "2021-12-10T15:15:14.967",
                "lastModified": "2021-12-14T00:00:00.000",
                "sourceIdentifier": "nvd@nist.gov",
                "metrics": {
                    "cvssMetricV31": [{
                        "cvssData": {
                            "baseScore": 10.0,
                            "baseSeverity": "CRITICAL",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                        },
                    }],
                },
                "weaknesses": [{
                    "description": [{"lang": "en", "value": "CWE-917"}],
                }],
                "configurations": [{
                    "nodes": [{
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [{
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:apache:log4j:2.0:*:*:*:*:*:*:*",
                            "versionStartIncluding": "2.0",
                            "versionEndExcluding": "2.15.0",
                        }],
                    }],
                }],
                "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html"}],
            }
        }

    def test_parse_cve_basic(self):
        provider = NvdProvider()
        record = provider.parse_cve(self._sample_vuln())
        assert record is not None
        assert record.cve_id == "CVE-2021-44228"
        assert record.description == "Apache Log4j2 JNDI RCE"
        assert record.cvss_version == "3.1"
        assert record.cvss_base_score == 10.0
        assert record.cvss_severity == "CRITICAL"
        assert "CVE-917" in record.cwe_ids or "CWE-917" in record.cwe_ids

    def test_parse_cpe_and_ranges(self):
        provider = NvdProvider()
        record = provider.parse_cve(self._sample_vuln())
        assert len(record.affected_version_ranges) == 1
        vr = record.affected_version_ranges[0]
        assert vr["version_start_including"] == "2.0"
        assert vr["version_end_excluding"] == "2.15.0"
        assert record.vendors == ["apache"]
        assert record.products == ["log4j"]

    def test_parse_invalid_cve_skipped(self):
        provider = NvdProvider()
        vuln = self._sample_vuln()
        vuln["cve"]["id"] = "INVALID"
        assert provider.parse_cve(vuln) is None

    def test_content_hash_is_stable(self):
        provider = NvdProvider()
        r1 = provider.parse_cve(self._sample_vuln())
        r2 = provider.parse_cve(self._sample_vuln())
        assert r1.content_hash == r2.content_hash

    def test_parse_dates(self):
        provider = NvdProvider()
        record = provider.parse_cve(self._sample_vuln())
        assert isinstance(record.published_date, datetime)
        assert isinstance(record.last_modified_date, datetime)


class TestKevParsing:
    def _sample_catalog(self):
        return {
            "catalogVersion": "v1.0",
            "catalogDate": "2026-12-01",
            "vulnerabilities": [
                {
                    "cveID": "CVE-2021-44228",
                    "vendorProject": "Apache",
                    "product": "Log4j",
                    "vulnerabilityName": "Apache Log4j2 RCE",
                    "dateAdded": "2021-12-11",
                    "dueDate": "2021-12-24",
                    "requiredAction": "Update to 2.15.0",
                    "shortDescription": "RCE in Log4j2",
                    "knownRansomwareCampaignUse": "Known",
                },
                {
                    "cveID": "invalid",
                    "vendorProject": "X",
                    "product": "Y",
                },
            ],
        }

    def test_parse_catalog(self):
        provider = KevProvider()
        version, date, records = provider.parse_catalog(self._sample_catalog())
        assert version == "v1.0"
        assert date is not None
        # invalid CVE filtered out
        assert len(records) == 1
        rec = records[0]
        assert rec.cve_id == "CVE-2021-44228"
        assert rec.vendor_project == "Apache"
        assert rec.ransomware_campaign is True
        assert rec.date_added is not None
        assert rec.due_date is not None

    def test_ransomware_unknown_flag(self):
        provider = KevProvider()
        catalog = self._sample_catalog()
        catalog["vulnerabilities"][0]["knownRansomwareCampaignUse"] = "Unknown"
        _, _, records = provider.parse_catalog(catalog)
        assert records[0].ransomware_campaign is False


class TestEpssParsing:
    def _sample_response(self):
        return {
            "data": [
                {"cve": "CVE-2021-44228", "epss": "0.975", "percentile": "0.999", "date": "2026-12-01"},
                {"cve": "CVE-2020-0001", "epss": "0.001", "percentile": "0.1", "date": "2026-12-01"},
                {"cve": "invalid", "epss": "0.5"},
                {"cve": "CVE-2020-9999", "epss": "1.5"},  # out of range -> skipped
            ]
        }

    def test_parse_response(self):
        provider = EpssProvider()
        records = provider.parse_response(self._sample_response())
        # invalid CVE and out-of-range probability skipped
        assert len(records) == 2
        assert records[0].cve_id == "CVE-2021-44228"
        assert records[0].probability == 0.975
        assert records[0].percentile == 0.999
        assert isinstance(records[0].score_date, datetime)

    def test_probability_bounds_validated(self):
        provider = EpssProvider()
        data = {"data": [{"cve": "CVE-2021-44228", "epss": "1.5"}]}
        records = provider.parse_response(data)
        assert len(records) == 0

    def test_negative_probability_rejected(self):
        provider = EpssProvider()
        data = {"data": [{"cve": "CVE-2021-44228", "epss": "-0.1"}]}
        records = provider.parse_response(data)
        assert len(records) == 0


class TestRateLimiter:
    def test_rate_limiter_allows_burst(self):
        limiter = _RateLimiter(requests_per_interval=5, interval_seconds=1.0)
        # Should not raise on 5 quick calls
        for _ in range(5):
            limiter.wait()


class TestCweNormalization:
    def test_valid_cwe_ids(self):
        assert normalize_cwe_id("79") == "CWE-79"
        assert normalize_cwe_id("CWE-79") == "CWE-79"
        assert normalize_cwe_id("cwe-917") == "CWE-917"
        assert normalize_cwe_id("  CWE-22  ") == "CWE-22"

    def test_invalid_cwe_ids(self):
        assert normalize_cwe_id("") is None
        assert normalize_cwe_id(None) is None
        assert normalize_cwe_id("notacwe") is None
        assert normalize_cwe_id("CWE-") is None


class TestCweCatalogParsing:
    """Fixture-based CWE catalog parsing tests (no network)."""

    def _catalog_xml(self) -> bytes:
        return (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7">'
            "<Weaknesses>"
            '<Weakness ID="79" Name="Cross-site Scripting">'
            "<Description>Product does not neutralize input.</Description>"
            "</Weakness>"
            '<Weakness ID="917" Name="Improper Neutralization of Special Elements used in an Expression Language Statement">'
            "<Description>Product does not neutralize EL syntax.</Description>"
            "</Weakness>"
            "</Weaknesses>"
            "</Weakness_Catalog>"
        ).encode("utf-8")

    def test_parse_catalog_extracts_weaknesses(self):
        provider = CweProvider()
        records = provider.parse_catalog(self._catalog_xml())
        assert len(records) == 2
        by_id = {r.cwe_id: r for r in records}
        assert "CWE-79" in by_id
        assert by_id["CWE-79"].name == "Cross-site Scripting"
        assert by_id["CWE-79"].description == "Product does not neutralize input."
        assert by_id["CWE-79"].reference_url == "https://cwe.mitre.org/data/definitions/CWE-79.html"
        assert by_id["CWE-79"].weakness_category == "Weakness"

    def test_parse_catalog_skips_invalid_ids(self):
        provider = CweProvider()
        xml = (
            '<?xml version="1.0"?>'
            '<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7"><Weaknesses>'
            '<Weakness ID="79" Name="X"><Description>d</Description></Weakness>'
            '<Weakness ID="" Name="NoId"><Description>d</Description></Weakness>'
            "</Weaknesses></Weakness_Catalog>"
        ).encode("utf-8")
        records = provider.parse_catalog(xml)
        assert len(records) == 1
        assert records[0].cwe_id == "CWE-79"

    def test_parse_catalog_normalizes_names_verbatim(self):
        """Names/descriptions are taken from MITRE verbatim, never synthesized."""
        provider = CweProvider()
        records = provider.parse_catalog(self._catalog_xml())
        rec = next(r for r in records if r.cwe_id == "CWE-917")
        assert rec.name.startswith("Improper Neutralization")
        assert "EL syntax" in rec.description

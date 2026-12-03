"""External vulnerability intelligence provider adapters.

Providers:
- NVD (National Vulnerability Database) CVE API 2.0
- CISA KEV catalog
- FIRST EPSS API
- MITRE CWE catalog (authoritative weakness definitions)

All providers use httpx with explicit timeouts, bounded retries, and rate-limit
handling. Provider URLs are allowlisted server-side.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx

logger = logging.getLogger(__name__)


# Provider URL allowlist (server-side, never exposed to frontend)
PROVIDER_URLS = {
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss": "https://api.first.org/data/v1/epss",
    # Authoritative MITRE CWE catalog. The versioned JSON feed is not published at
    # a stable URL; the official XML zip is the canonical distribution.
    "cwe": "https://cwe.mitre.org/data/xml/cwec_v4.16.xml.zip",
}

DEFAULT_TIMEOUT_SECONDS = 30
DEFAULT_MAX_RETRIES = 3
DEFAULT_BACKOFF_BASE = 2
DEFAULT_RATE_LIMIT_DELAY = 6.0  # NVD without API key: 5 req/30s -> ~6s between
MAX_PAGE_SIZE = 2000

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def validate_cve_id(cve_id: str) -> bool:
    """Strictly validate a CVE identifier format (CVE-YYYY-NNNNN)."""
    if not cve_id or not isinstance(cve_id, str):
        return False
    return bool(CVE_ID_RE.match(cve_id.strip()))


def normalize_cve_id(cve_id: str) -> Optional[str]:
    """Normalize a CVE identifier to uppercase, stripped form, or None if invalid."""
    if not cve_id:
        return None
    normalized = cve_id.strip().upper()
    return normalized if validate_cve_id(normalized) else None


@dataclass
class ProviderResult:
    """Structured result from a provider sync run."""
    provider: str
    records_fetched: int = 0
    records_inserted: int = 0
    records_updated: int = 0
    records_skipped: int = 0
    errors: List[str] = field(default_factory=list)
    last_checkpoint: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class ProviderError(Exception):
    """Raised when a provider returns an unrecoverable error."""


class RateLimitError(ProviderError):
    """Raised on HTTP 429 from a provider."""


class _RateLimiter:
    """Simple bounded rate limiter (token bucket)."""

    def __init__(self, requests_per_interval: int, interval_seconds: float):
        self.requests_per_interval = requests_per_interval
        self.interval_seconds = interval_seconds
        self._last_request_time = 0.0
        self._request_count = 0

    def wait(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_request_time
        if elapsed >= self.interval_seconds:
            self._request_count = 0
            self._last_request_time = now
        if self._request_count >= self.requests_per_interval:
            sleep_time = self.interval_seconds - elapsed
            if sleep_time > 0:
                time.sleep(sleep_time)
            self._last_request_time = time.monotonic()
            self._request_count = 0
        self._request_count += 1


class BaseProvider:
    """Base HTTP provider with retries, timeout, and rate limiting."""

    provider_name = "base"

    def __init__(
        self,
        *,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        api_key: Optional[str] = None,
    ):
        self.timeout = timeout
        self.max_retries = max_retries
        self.api_key = api_key

    def _headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json", "User-Agent": "VA-Scanner/0.1 Intelligence"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers

    def _fetch_json(
        self,
        url: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        rate_limiter: Optional[_RateLimiter] = None,
        backoff_base: int = DEFAULT_BACKOFF_BASE,
    ) -> Dict[str, Any]:
        """Fetch JSON with bounded retries and exponential backoff."""
        last_exc: Optional[Exception] = None
        for attempt in range(self.max_retries):
            try:
                if rate_limiter is not None:
                    rate_limiter.wait()
                with httpx.Client(timeout=self.timeout) as client:
                    response = client.get(url, params=params, headers=self._headers())
                if response.status_code == 429:
                    raise RateLimitError("Provider rate limit (HTTP 429)")
                if response.status_code == 403:
                    raise ProviderError("Provider access forbidden (HTTP 403)")
                response.raise_for_status()
                return response.json()
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_exc = exc
                logger.warning(
                    "%s request failed (attempt %d/%d): %s",
                    self.provider_name, attempt + 1, self.max_retries, exc,
                )
            except RateLimitError:
                last_exc = RateLimitError("HTTP 429")
                logger.warning(
                    "%s rate limited (attempt %d/%d)",
                    self.provider_name, attempt + 1, self.max_retries,
                )
            except httpx.HTTPStatusError as exc:
                last_exc = exc
                logger.warning(
                    "%s HTTP error (attempt %d/%d): %s",
                    self.provider_name, attempt + 1, self.max_retries, exc,
                )
            if attempt < self.max_retries - 1:
                delay = backoff_base ** attempt
                time.sleep(delay)
        raise ProviderError(f"{self.provider_name} failed after {self.max_retries} attempts: {last_exc}")


# --- NVD Provider -----------------------------------------------------------

def _severity_from_cvss(score: Optional[float]) -> Optional[str]:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "none"


def _extract_cpe_2_0(cpe_str: str) -> Dict[str, str]:
    parts = cpe_str.split(":")
    return {
        "part": parts[2] if len(parts) > 2 else "",
        "vendor": parts[3] if len(parts) > 3 else "",
        "product": parts[4] if len(parts) > 4 else "",
        "version": parts[5] if len(parts) > 5 else "",
    }


@dataclass
class NvdCveRecord:
    """Normalized NVD CVE record."""
    cve_id: str
    description: Optional[str] = None
    published_date: Optional[datetime] = None
    last_modified_date: Optional[datetime] = None
    cvss_version: Optional[str] = None
    cvss_base_score: Optional[float] = None
    cvss_severity: Optional[str] = None
    cvss_vector: Optional[str] = None
    cwe_ids: List[str] = field(default_factory=list)
    cpe_criteria: List[Dict[str, Any]] = field(default_factory=list)
    affected_version_ranges: List[Dict[str, Any]] = field(default_factory=list)
    vendors: List[str] = field(default_factory=list)
    products: List[str] = field(default_factory=list)
    reference_urls: List[str] = field(default_factory=list)
    advisory_info: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def content_hash(self) -> str:
        canonical = json.dumps({
            "cve_id": self.cve_id,
            "description": self.description,
            "cvss": (self.cvss_base_score, self.cvss_vector, self.cvss_version),
            "cwe": sorted(self.cwe_ids),
            "refs": sorted(self.reference_urls),
        }, sort_keys=True)
        return hashlib.sha256(canonical.encode()).hexdigest()


class NvdProvider(BaseProvider):
    """NVD CVE API 2.0 provider."""

    provider_name = "nvd"

    def __init__(
        self,
        *,
        api_key: Optional[str] = None,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ):
        super().__init__(timeout=timeout, max_retries=max_retries, api_key=api_key)
        # Without API key NVD allows ~5 requests/30s.
        if api_key:
            self._rate_limiter = _RateLimiter(requests_per_interval=50, interval_seconds=30)
        else:
            self._rate_limiter = _RateLimiter(requests_per_interval=5, interval_seconds=30)

    def _parse_datetime(self, value: Optional[str]) -> Optional[datetime]:
        if not value:
            return None
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            try:
                return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f")
            except ValueError:
                return None

    def _extract_metrics(self, vuln: Dict[str, Any]) -> tuple:
        cvss_version = None
        cvss_base_score = None
        cvss_severity = None
        cvss_vector = None
        metrics = vuln.get("metrics") or {}
        # Prefer v3.1 then v4.0 then v2
        if "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
            m = metrics["cvssMetricV31"][0]
            data = m.get("cvssData", {})
            cvss_version = "3.1"
            cvss_base_score = data.get("baseScore")
            cvss_severity = data.get("baseSeverity") or cvss_severity
            cvss_vector = data.get("vectorString")
        elif "cvssMetricV40" in metrics and metrics["cvssMetricV40"]:
            m = metrics["cvssMetricV40"][0]
            data = m.get("cvssData", {})
            cvss_version = "4.0"
            cvss_base_score = data.get("baseScore")
            cvss_vector = data.get("vectorString")
        elif "cvssMetricV30" in metrics and metrics["cvssMetricV30"]:
            m = metrics["cvssMetricV30"][0]
            data = m.get("cvssData", {})
            cvss_version = "3.0"
            cvss_base_score = data.get("baseScore")
            cvss_severity = data.get("baseSeverity") or cvss_severity
            cvss_vector = data.get("vectorString")
        elif "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
            m = metrics["cvssMetricV2"][0]
            data = m.get("cvssData", {})
            cvss_version = "2.0"
            cvss_base_score = data.get("baseScore")
            cvss_vector = data.get("vectorString")
        if cvss_severity is None and cvss_base_score is not None:
            cvss_severity = _severity_from_cvss(cvss_base_score)
        return cvss_version, cvss_base_score, cvss_severity, cvss_vector

    def parse_cve(self, vuln: Dict[str, Any]) -> Optional[NvdCveRecord]:
        cve_block = (vuln.get("cve") or {})
        cve_id = cve_block.get("id")
        if not cve_id or not validate_cve_id(cve_id):
            return None
        # Description: prefer English
        description = None
        for desc in cve_block.get("descriptions", []):
            if desc.get("lang") == "en":
                description = desc.get("value")
                break
        if description is None and cve_block.get("descriptions"):
            description = cve_block["descriptions"][0].get("value")

        cvss_version, cvss_base_score, cvss_severity, cvss_vector = self._extract_metrics(cve_block)

        # CWE
        cwe_ids: List[str] = []
        weaknesses = cve_block.get("weaknesses") or []
        for weakness in weaknesses:
            for wd in weakness.get("description", []):
                cwe_val = wd.get("value")
                if cwe_val and cwe_val.startswith("CWE-"):
                    if cwe_val not in cwe_ids:
                        cwe_ids.append(cwe_val)

        # Configurations / CPE
        cpe_criteria: List[Dict[str, Any]] = []
        affected_version_ranges: List[Dict[str, Any]] = []
        vendors: set = set()
        products: set = set()
        configurations = cve_block.get("configurations") or []
        for config in configurations:
            for node in config.get("nodes", []):
                negated = node.get("negate", False)
                operator = node.get("operator", "AND")
                for match in node.get("cpeMatch", []):
                    criteria = match.get("criteria", "")
                    vulnerable = match.get("vulnerable", True)
                    if negated:
                        continue
                    cpe_info = _extract_cpe_2_0(criteria)
                    if cpe_info["vendor"]:
                        vendors.add(cpe_info["vendor"])
                    if cpe_info["product"]:
                        products.add(cpe_info["product"])
                    cpe_criteria.append({
                        "criteria": criteria,
                        "vulnerable": vulnerable,
                        "operator": operator,
                        **cpe_info,
                    })
                    vr = {
                        "criteria": criteria,
                        "vendor": cpe_info.get("vendor"),
                        "product": cpe_info.get("product"),
                        "version": cpe_info.get("version"),
                        "version_start_including": match.get("versionStartIncluding"),
                        "version_start_excluding": match.get("versionStartExcluding"),
                        "version_end_including": match.get("versionEndIncluding"),
                        "version_end_excluding": match.get("versionEndExcluding"),
                    }
                    affected_version_ranges.append(vr)

        # References
        reference_urls = []
        for ref in cve_block.get("references", []):
            url = ref.get("url")
            if url:
                reference_urls.append(url)

        published = self._parse_datetime(cve_block.get("published"))
        last_modified = self._parse_datetime(cve_block.get("lastModified"))

        return NvdCveRecord(
            cve_id=cve_id,
            description=description,
            published_date=published,
            last_modified_date=last_modified,
            cvss_version=cvss_version,
            cvss_base_score=cvss_base_score,
            cvss_severity=cvss_severity,
            cvss_vector=cvss_vector,
            cwe_ids=cwe_ids,
            cpe_criteria=cpe_criteria,
            affected_version_ranges=affected_version_ranges,
            vendors=sorted(vendors),
            products=sorted(products),
            reference_urls=reference_urls,
            advisory_info={"sourceIdentifier": cve_block.get("sourceIdentifier")},
            raw=vuln,
        )

    def fetch_page(
        self,
        *,
        start_index: int = 0,
        results_per_page: int = 100,
        last_mod_start: Optional[datetime] = None,
        last_mod_end: Optional[datetime] = None,
        cve_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Fetch one page of NVD CVEs."""
        params: Dict[str, Any] = {
            "startIndex": start_index,
            "resultsPerPage": min(results_per_page, MAX_PAGE_SIZE),
        }
        if cve_id:
            params["cveId"] = cve_id
        if last_mod_start:
            params["lastModStartDate"] = last_mod_start.strftime("%Y-%m-%dT%H:%M:%S.000")
            params["lastModEndDate"] = (last_mod_end or datetime.now(timezone.utc)).strftime(
                "%Y-%m-%dT%H:%M:%S.000"
            )
        return self._fetch_json(PROVIDER_URLS["nvd"], params=params, rate_limiter=self._rate_limiter)

    def fetch_incremental(
        self,
        *,
        last_mod_start: datetime,
        last_mod_end: Optional[datetime] = None,
        max_results: int = 2000,
    ) -> ProviderResult:
        """Incremental sync: fetch CVEs modified since last checkpoint."""
        result = ProviderResult(provider=self.provider_name)
        start_index = 0
        total_results = None
        while start_index < (total_results or max_results + 1):
            try:
                data = self.fetch_page(
                    start_index=start_index,
                    results_per_page=100,
                    last_mod_start=last_mod_start,
                    last_mod_end=last_mod_end,
                )
            except ProviderError as exc:
                result.errors.append(str(exc))
                break
            total_results = data.get("totalResults", 0)
            vulns = data.get("vulnerabilities", [])
            if not vulns:
                break
            for vuln in vulns:
                result.records_fetched += 1
                record = self.parse_cve(vuln)
                if record is None:
                    result.records_skipped += 1
                    continue
                result.metadata.setdefault("records", []).append(record)
            start_index += len(vulns)
            if start_index >= total_results:
                break
        if total_results is not None:
            result.last_checkpoint = datetime.now(timezone.utc).isoformat()
            result.metadata["total_results"] = total_results
        return result

    def fetch_single(self, cve_id: str) -> Optional[NvdCveRecord]:
        normalized = normalize_cve_id(cve_id)
        if not normalized:
            return None
        data = self.fetch_page(cve_id=normalized, results_per_page=1)
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return None
        return self.parse_cve(vulns[0])


# --- CISA KEV Provider ------------------------------------------------------

@dataclass
class KevRecord:
    """Normalized KEV catalog entry."""
    cve_id: str
    vendor_project: Optional[str] = None
    product: Optional[str] = None
    vulnerability_name: Optional[str] = None
    date_added: Optional[datetime] = None
    due_date: Optional[datetime] = None
    required_action: Optional[str] = None
    short_description: Optional[str] = None
    ransomware_campaign: Optional[bool] = None
    catalog_version: Optional[str] = None
    catalog_date: Optional[datetime] = None


class KevProvider(BaseProvider):
    """CISA Known Exploited Vulnerabilities provider."""

    provider_name = "kev"

    def parse_catalog(self, data: Dict[str, Any]) -> tuple:
        """Parse the KEV catalog JSON.

        Returns (catalog_version, catalog_date, list[KevRecord]).
        """
        catalog_version = data.get("catalogVersion")
        catalog_date_raw = data.get("catalogDate")
        try:
            catalog_date = datetime.strptime(catalog_date_raw, "%Y-%m-%d").replace(
                tzinfo=timezone.utc
            ) if catalog_date_raw else None
        except ValueError:
            catalog_date = None

        records: List[KevRecord] = []
        vulnerabilities = data.get("vulnerabilities", []) or []
        for entry in vulnerabilities:
            cve_id = entry.get("cveID")
            if not cve_id or not validate_cve_id(cve_id):
                continue

            def _parse_date(v):
                if not v:
                    return None
                try:
                    return datetime.strptime(v, "%Y-%m-%d").replace(tzinfo=timezone.utc)
                except ValueError:
                    return None

            records.append(KevRecord(
                cve_id=cve_id,
                vendor_project=entry.get("vendorProject"),
                product=entry.get("product"),
                vulnerability_name=entry.get("vulnerabilityName"),
                date_added=_parse_date(entry.get("dateAdded")),
                due_date=_parse_date(entry.get("dueDate")),
                required_action=entry.get("requiredAction"),
                short_description=entry.get("shortDescription"),
                ransomware_campaign=entry.get("knownRansomwareCampaignUse") == "Known",
                catalog_version=catalog_version,
                catalog_date=catalog_date,
            ))
        return catalog_version, catalog_date, records

    def fetch_catalog(self) -> ProviderResult:
        """Fetch the full KEV catalog."""
        result = ProviderResult(provider=self.provider_name)
        data = self._fetch_json(PROVIDER_URLS["kev"])
        catalog_version, catalog_date, records = self.parse_catalog(data)
        result.records_fetched = len(records)
        result.metadata["records"] = records
        result.metadata["catalog_version"] = catalog_version
        result.metadata["catalog_date"] = catalog_date.isoformat() if catalog_date else None
        result.last_checkpoint = datetime.now(timezone.utc).isoformat()
        return result


# --- FIRST EPSS Provider ----------------------------------------------------

@dataclass
class EpssRecord:
    """Normalized EPSS score record."""
    cve_id: str
    probability: float
    percentile: Optional[float] = None
    score_date: Optional[datetime] = None


class EpssProvider(BaseProvider):
    """FIRST EPSS provider."""

    provider_name = "epss"

    def parse_response(self, data: Dict[str, Any]) -> List[EpssRecord]:
        records: List[EpssRecord] = []
        for entry in data.get("data", []):
            cve_id = entry.get("cve")
            if not cve_id or not validate_cve_id(cve_id):
                continue
            try:
                probability = float(entry.get("epss"))
            except (TypeError, ValueError):
                continue
            if not (0.0 <= probability <= 1.0):
                # EPSS must be in [0,1]; skip invalid
                continue
            percentile_raw = entry.get("percentile")
            try:
                percentile = float(percentile_raw) if percentile_raw is not None else None
            except (TypeError, ValueError):
                percentile = None
            date_raw = entry.get("date")
            try:
                score_date = datetime.strptime(date_raw, "%Y-%m-%d").replace(
                    tzinfo=timezone.utc
                ) if date_raw else None
            except ValueError:
                score_date = None
            records.append(EpssRecord(
                cve_id=cve_id,
                probability=probability,
                percentile=percentile,
                score_date=score_date,
            ))
        return records

    def fetch_batch(self, cve_ids: List[str]) -> ProviderResult:
        """Fetch EPSS scores for a batch of CVE IDs (max 100 per request)."""
        result = ProviderResult(provider=self.provider_name)
        valid = [c for c in cve_ids if validate_cve_id(c)]
        # EPSS accepts up to 100 CVEs per request
        for i in range(0, len(valid), 100):
            batch = valid[i:i + 100]
            params = {"cve": ",".join(batch)}
            try:
                data = self._fetch_json(PROVIDER_URLS["epss"], params=params)
            except ProviderError as exc:
                result.errors.append(str(exc))
                continue
            records = self.parse_response(data)
            result.records_fetched += len(records)
            result.metadata.setdefault("records", []).extend(records)
        result.last_checkpoint = datetime.now(timezone.utc).isoformat()
        return result

    def fetch_single(self, cve_id: str) -> Optional[EpssRecord]:
        normalized = normalize_cve_id(cve_id)
        if not normalized:
            return None
        result = self.fetch_batch([normalized])
        records = result.metadata.get("records", [])
        return records[0] if records else None


# --- MITRE CWE Provider -----------------------------------------------------

CWE_NAMESPACE = "{http://cwe.mitre.org/cwe-7}"
MAX_CWE_DESCRIPTION_LEN = 4000


@dataclass
class CweRecord:
    """A single authoritative CWE weakness definition."""

    cwe_id: str
    name: Optional[str] = None
    description: Optional[str] = None
    weakness_category: Optional[str] = None
    reference_url: Optional[str] = None


def normalize_cwe_id(value: str) -> Optional[str]:
    """Normalize a CWE reference to ``CWE-NNNN`` form, or None if invalid."""
    if not value:
        return None
    match = re.match(r"^(?:CWE-)?(\d+)$", value.strip(), flags=re.IGNORECASE)
    return f"CWE-{match.group(1)}" if match else None


class CweProvider:
    """MITRE CWE catalog provider (authoritative weakness definitions).

    Parses the official MITRE CWE catalog (XML zip). Only ``Weakness`` entries
    are ingested; names/descriptions are taken verbatim from MITRE and never
    synthesized.
    """

    provider_name = "cwe"

    def __init__(self, *, timeout: int = 60):
        self.timeout = timeout

    def _fetch_catalog_xml(self) -> bytes:
        """Download and return the extracted catalog XML bytes."""
        import io
        import zipfile

        last_exc: Optional[Exception] = None
        for attempt in range(DEFAULT_MAX_RETRIES):
            try:
                headers = {"User-Agent": "VA-Scanner/0.1 Intelligence"}
                with httpx.Client(timeout=self.timeout, follow_redirects=True) as client:
                    response = client.get(PROVIDER_URLS["cwe"], headers=headers)
                response.raise_for_status()
                archive = zipfile.ZipFile(io.BytesIO(response.content))
                xml_name = next(
                    (n for n in archive.namelist() if n.endswith(".xml")), None
                )
                if xml_name is None:
                    raise ProviderError("CWE catalog archive contains no XML member")
                return archive.read(xml_name)
            except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPStatusError) as exc:
                last_exc = exc
                logger.warning(
                    "CWE catalog download failed (attempt %d/%d): %s",
                    attempt + 1, DEFAULT_MAX_RETRIES, exc,
                )
            if attempt < DEFAULT_MAX_RETRIES - 1:
                time.sleep(DEFAULT_BACKOFF_BASE ** attempt)
        raise ProviderError(
            f"CWE catalog download failed after {DEFAULT_MAX_RETRIES} attempts: {last_exc}"
        )

    def parse_catalog(self, xml_bytes: bytes) -> List[CweRecord]:
        """Parse CWE weakness records from catalog XML bytes."""
        import xml.etree.ElementTree as ET

        root = ET.fromstring(xml_bytes)
        records: List[CweRecord] = []
        for weakness in root.findall(f".//{CWE_NAMESPACE}Weakness"):
            raw_id = weakness.get("ID")
            cwe_id = normalize_cwe_id(f"CWE-{raw_id}") if raw_id else None
            if not cwe_id:
                continue
            name = weakness.get("Name")
            desc_el = weakness.find(f"{CWE_NAMESPACE}Description")
            description = (desc_el.text or "").strip() if desc_el is not None else None
            if description and len(description) > MAX_CWE_DESCRIPTION_LEN:
                description = description[:MAX_CWE_DESCRIPTION_LEN]
            records.append(CweRecord(
                cwe_id=cwe_id,
                name=name,
                description=description or None,
                weakness_category="Weakness",
                reference_url=f"https://cwe.mitre.org/data/definitions/{cwe_id}.html",
            ))
        return records

    def fetch_catalog(self) -> ProviderResult:
        """Fetch and parse the full authoritative CWE catalog."""
        result = ProviderResult(provider=self.provider_name)
        try:
            xml_bytes = self._fetch_catalog_xml()
        except ProviderError as exc:
            result.errors.append(str(exc))
            return result
        records = self.parse_catalog(xml_bytes)
        result.records_fetched = len(records)
        result.metadata["records"] = records
        result.last_checkpoint = datetime.now(timezone.utc).isoformat()
        return result

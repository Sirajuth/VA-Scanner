"""Version-aware affected-version matching engine for CVE intelligence.

Supports CPE criteria matching and ecosystem-specific version comparison:
- Semantic Versioning
- PEP 440 (Python)
- Debian package versions
- RPM package versions
"""

import json
import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class VersionRange:
    """Parsed version range with boundary semantics."""
    version_start_including: Optional[str] = None
    version_start_excluding: Optional[str] = None
    version_end_including: Optional[str] = None
    version_end_excluding: Optional[str] = None


@dataclass
class AssessmentResult:
    """Assessment outcome with evidence for audit trail."""
    status: str
    confidence: str
    evidence: dict = field(default_factory=dict)
    explanation: str = ""


@dataclass
class DetectedProduct:
    """Product/version detected by a scanner."""
    vendor: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    cpe: Optional[str] = None
    detection_source: str = "unknown"
    confidence: str = "high"


def _parse_semantic_version(version_str: str) -> tuple:
    """Parse semver into a fixed-width comparable tuple (major, minor, patch, pre, pre_num)."""
    version_str = version_str.strip()
    match = re.match(
        r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+]([0-9A-Za-z.-]+))?", version_str
    )
    if not match:
        return (0, 0, 0, 0, 0)
    major = int(match.group(1))
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    prerelease = match.group(4)
    pre_order = -1 if prerelease else 0
    return (major, minor, patch, pre_order, 0)


def _parse_pep440_version(version_str: str) -> tuple:
    """Parse PEP 440 version into (major, minor, patch, pre_order, pre_num)."""
    version_str = version_str.strip()
    # Allow an optional separator (. - _) before the pre-release tag.
    match = re.match(
        r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[.\-_]?(rc|a|b|c|dev|post)[.\-_]?(\d+))?",
        version_str,
    )
    if not match:
        return (0, 0, 0, 0, 0)
    major = int(match.group(1))
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    pre_tag = match.group(4)
    pre_num = int(match.group(5) or 0)
    if not pre_tag:
        return (major, minor, patch, 0, 0)
    # Ordering: dev < a < b/c < rc < release < post
    pre_order = {"dev": -5, "a": -4, "b": -3, "c": -3, "rc": -2, "post": 1}.get(pre_tag, 0)
    return (major, minor, patch, pre_order, pre_num)


def _alphanumeric_key(part: str):
    """Split a part like '1ubuntu1' into comparable segments.

    Returns a tuple of (int, str) pairs so numeric and text segments compare
    in a stable, meaningful way.
    """
    segments = re.findall(r"(\d+|\D+)", part)
    key = []
    for seg in segments:
        if seg.isdigit():
            # (0, n, "") sorts numeric before text at the same position
            key.append((0, int(seg), ""))
        else:
            key.append((1, 0, seg))
    return tuple(key)


def _parse_debian_version(version_str: str) -> tuple:
    """Parse Debian version (e.g., 1.2.3-4ubuntu1.2) into a comparable tuple."""
    version_str = version_str.strip()
    if "-" in version_str:
        upstream, revision = version_str.split("-", 1)
    else:
        upstream, revision = version_str, "0"
    up_parts = re.split(r"[.~]", upstream)
    up_key = tuple(_alphanumeric_key(p) for p in up_parts)
    rev_parts = re.split(r"[.]", revision)
    rev_key = tuple(_alphanumeric_key(p) for p in rev_parts)
    return (up_key, rev_key)


def _parse_rpm_version(version_str: str) -> tuple:
    """Parse RPM version (e.g., 1.2.3-4.el8) into a comparable tuple."""
    version_str = version_str.strip()
    if "-" in version_str:
        version_part, release = version_str.split("-", 1)
    else:
        version_part, release = version_str, "0"
    ver_parts = re.split(r"[.]", version_part)
    ver_key = tuple(_alphanumeric_key(p) for p in ver_parts)
    rel_key = _alphanumeric_key(release)
    return (ver_key, rel_key)


def compare_versions(v1: str, v2: str, ecosystem: str = "semver") -> int:
    """Compare two version strings.

    Returns:
        -1 if v1 < v2
        0 if v1 == v2
        1 if v1 > v2
    """
    parsers = {
        "semver": _parse_semantic_version,
        "python": _parse_pep440_version,
        "pypi": _parse_pep440_version,
        "pip": _parse_pep440_version,
        "pep440": _parse_pep440_version,
        "debian": _parse_debian_version,
        "deb": _parse_debian_version,
        "rpm": _parse_rpm_version,
        "el": _parse_rpm_version,
        "rhel": _parse_rpm_version,
    }
    parser = parsers.get(ecosystem.lower(), _parse_semantic_version)
    try:
        v1_parsed = parser(v1)
        v2_parsed = parser(v2)
    except (ValueError, AttributeError):
        if v1 == v2:
            return 0
        return -1 if v1 < v2 else 1
    if v1_parsed < v2_parsed:
        return -1
    if v1_parsed > v2_parsed:
        return 1
    return 0


def is_version_in_range(
    detected_version: str,
    range_spec: VersionRange,
    ecosystem: str = "semver",
) -> bool:
    """Check if a version falls within a range specification."""
    if not detected_version:
        return False

    if range_spec.version_start_including:
        if compare_versions(detected_version, range_spec.version_start_including, ecosystem) < 0:
            return False
    if range_spec.version_start_excluding:
        if compare_versions(detected_version, range_spec.version_start_excluding, ecosystem) <= 0:
            return False
    if range_spec.version_end_including:
        if compare_versions(detected_version, range_spec.version_end_including, ecosystem) > 0:
            return False
    if range_spec.version_end_excluding:
        if compare_versions(detected_version, range_spec.version_end_excluding, ecosystem) >= 0:
            return False
    return True


def parse_cpe(cpe_str: str) -> Optional[dict]:
    """Parse a CPE 2.3 string into components."""
    if not cpe_str:
        return None
    parts = cpe_str.split(":")
    if len(parts) < 6 or parts[0] != "cpe":
        return None
    return {
        "part": parts[2] if len(parts) > 2 else None,
        "vendor": parts[3] if len(parts) > 3 else None,
        "product": parts[4] if len(parts) > 4 else None,
        "version": parts[5] if len(parts) > 5 else None,
        "update": parts[6] if len(parts) > 6 else None,
        "edition": parts[7] if len(parts) > 7 else None,
    }


def cpe_matches(detected_cpe: str, criteria_cpe: str, ignore_version: bool = False) -> bool:
    """Check if a detected CPE matches vulnerability criteria CPE."""
    detected = parse_cpe(detected_cpe)
    criteria = parse_cpe(criteria_cpe)
    if not detected or not criteria:
        return False
    if criteria["vendor"] not in ("*", None) and detected["vendor"] != criteria["vendor"]:
        return False
    if criteria["product"] not in ("*", None) and detected["product"] != criteria["product"]:
        return False
    if not ignore_version:
        if criteria["version"] not in ("*", None, "") and detected["version"] != criteria["version"]:
            return False
    return True


def normalize_product_name(name: str) -> str:
    """Normalize product name for matching (lowercase, unify separators)."""
    if not name:
        return ""
    normalized = name.lower().strip()
    normalized = re.sub(r"[\s_\-]+", "_", normalized)
    return normalized


def matches_affected_product(
    detected: DetectedProduct,
    affected: dict,
    ecosystem: str = "semver",
) -> AssessmentResult:
    """Assess whether a detected product is affected by a CVE.

    Rules enforced:
    - Exact product/version evidence is required for confirmed_affected.
    - Missing version must yield potentially_affected or unknown, never confirmed.
    - Product mismatch yields not_affected.
    """
    evidence = {
        "detected": {
            "vendor": detected.vendor,
            "product": detected.product,
            "version": detected.version,
            "cpe": detected.cpe,
        },
        "affected": affected,
    }

    # If a CPE is present, use its version/vendor/product as authoritative evidence.
    effective_vendor = detected.vendor
    effective_product = detected.product
    effective_version = detected.version
    if detected.cpe:
        parsed = parse_cpe(detected.cpe)
        if parsed:
            if not effective_version and parsed.get("version") not in ("*", None, ""):
                effective_version = parsed["version"]
            if not effective_vendor and parsed.get("vendor") not in ("*", None, ""):
                effective_vendor = parsed["vendor"]
            if not effective_product and parsed.get("product") not in ("*", None, ""):
                effective_product = parsed["product"]

    # Build a normalized detected view using CPE-derived values.
    normalized_detected = DetectedProduct(
        vendor=effective_vendor,
        product=effective_product,
        version=effective_version,
        cpe=detected.cpe,
        detection_source=detected.detection_source,
        confidence=detected.confidence,
    )

    vendor_match = (
        normalized_detected.vendor and affected.get("vendor") and
        normalize_product_name(normalized_detected.vendor) == normalize_product_name(affected["vendor"])
    )
    product_match = (
        normalized_detected.product and affected.get("product") and
        normalize_product_name(normalized_detected.product) == normalize_product_name(affected["product"])
    )

    cpe_match = False
    cpe_exact_version = False
    if detected.cpe and affected.get("cpe_identifier"):
        cpe_match = cpe_matches(detected.cpe, affected["cpe_identifier"])
        # If the CPE versions are concrete and equal, this is exact-version evidence.
        detected_cpe = parse_cpe(detected.cpe)
        criteria_cpe = parse_cpe(affected["cpe_identifier"])
        if detected_cpe and criteria_cpe:
            dv = detected_cpe.get("version")
            cv = criteria_cpe.get("version")
            if dv and cv and dv not in ("*", "") and cv not in ("*", "") and dv == cv:
                cpe_exact_version = True

    # No product-level match means not relevant.
    if not (vendor_match or product_match or cpe_match):
        return AssessmentResult(
            status="not_affected",
            confidence="high",
            evidence=evidence,
            explanation="Product does not match vulnerability criteria",
        )

    # Missing version -> can never be confirmed.
    if not normalized_detected.version:
        return AssessmentResult(
            status="potentially_affected",
            confidence="low",
            evidence=evidence,
            explanation="Product matches but version information is missing",
        )

    # CPE match with a concrete equal version is authoritative exact-version evidence.
    if cpe_exact_version:
        return AssessmentResult(
            status="confirmed_affected",
            confidence="high",
            evidence=evidence,
            explanation="CPE match with exact version evidence",
        )

    range_spec = VersionRange(
        version_start_including=affected.get("version_start_including"),
        version_start_excluding=affected.get("version_start_excluding"),
        version_end_including=affected.get("version_end_including"),
        version_end_excluding=affected.get("version_end_excluding"),
    )
    has_range = any([
        range_spec.version_start_including,
        range_spec.version_start_excluding,
        range_spec.version_end_including,
        range_spec.version_end_excluding,
    ])

    # Exact version match (authoritative single-version advisory).
    affected_version = affected.get("version")
    if affected_version and affected_version != "*":
        if compare_versions(normalized_detected.version, affected_version, ecosystem) == 0:
            return AssessmentResult(
                status="confirmed_affected",
                confidence="high",
                evidence=evidence,
                explanation=f"Exact version match: {normalized_detected.version} == {affected_version}",
            )

    if not has_range:
        # Only a single affected version was checked above; no range to fall inside.
        return AssessmentResult(
            status="potentially_affected",
            confidence="medium",
            evidence=evidence,
            explanation="Product matches but no specific version range in intelligence",
        )

    if is_version_in_range(normalized_detected.version, range_spec, ecosystem):
        return AssessmentResult(
            status="confirmed_affected",
            confidence="high",
            evidence=evidence,
            explanation=f"Version {normalized_detected.version} falls within affected range",
        )
    return AssessmentResult(
        status="not_affected",
        confidence="high",
        evidence=evidence,
        explanation=f"Version {normalized_detected.version} is outside affected range",
    )


def extract_version_range(affected_product_record) -> VersionRange:
    """Extract version range from an AffectedProduct model or dict."""
    if hasattr(affected_product_record, "__dict__"):
        record = affected_product_record.__dict__
    else:
        record = affected_product_record
    return VersionRange(
        version_start_including=record.get("version_start_including"),
        version_start_excluding=record.get("version_start_excluding"),
        version_end_including=record.get("version_end_including"),
        version_end_excluding=record.get("version_end_excluding"),
    )


# Assessment status constants
class AssessmentStatus:
    CONFIRMED_AFFECTED = "confirmed_affected"
    POTENTIALLY_AFFECTED = "potentially_affected"
    NOT_AFFECTED = "not_affected"
    UNKNOWN = "unknown"
    NEEDS_REVIEW = "needs_review"


# Confidence levels
class ConfidenceLevel:
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

"""Server-side data classification, redaction and cloud-egress policy (Phase 8).

This is a critical security boundary. Before any data is serialized into an AI
provider request, every field is classified into a :class:`DataCategory`. The
cloud egress policy then decides whether each category may be transmitted:

- Public intelligence categories are allowed after policy evaluation.
- Restricted categories are redacted or block the request unless the
  administrator explicitly allowed them.
- Blocked-by-default categories (credentials, secrets, raw artifacts, personal
  data) are NEVER transmitted, even if a policy tries to allow them.

Redaction happens on the backend before provider serialization. We never rely
on the model to protect data after transmission. Policy evaluation fails closed.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from app.models.ai import DataCategory

logger = logging.getLogger(__name__)


# Field names that by definition carry raw scanner output / complete raw scan
# dumps. These are a BLOCKED-by-default category regardless of content because
# they routinely embed internal hostnames, credentials and full evidence.
_RAW_ARTIFACT_FIELDS = frozenset({
    "scanner_evidence",
    "raw_output",
    "raw_output_path",
    "raw_scan_output",
    "full_output",
    "xml_output",
    "jsonl_output",
    "nmap_xml",
    "nuclei_jsonl",
    "zap_alerts_raw",
    "evidence_blob",
    "raw_artifact",
})


class PolicyError(Exception):
    """Raised when classification or policy evaluation fails (fail closed)."""


class CloudNotApprovedError(PolicyError):
    """Raised when cloud processing is requested without explicit approval."""


class BlockedCategoryError(PolicyError):
    """Raised when a blocked-by-default category is present."""


class RedactionRequiredError(PolicyError):
    """Raised when redaction is impossible and policy is set to block."""


@dataclass
class ClassifiedValue:
    """A single classified data value."""

    category: str
    value: Any
    is_secret: bool = False


@dataclass
class ClassificationResult:
    """Outcome of classifying a payload field-by-field."""

    # Categories that will be transmitted (post-redaction).
    included: Set[str] = field(default_factory=set)
    # Categories that were present but redacted.
    redacted: Set[str] = field(default_factory=set)
    # Categories that were present and blocked.
    blocked: Set[str] = field(default_factory=set)
    # The sanitized payload safe for provider serialization.
    sanitized: Dict[str, Any] = field(default_factory=dict)


# --- Pattern detectors -------------------------------------------------------

# IPv4 / IPv6 (including common private ranges).
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Hostnames / FQDNs (excluding obvious CVE/CWE tokens).
_HOSTNAME_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|org|net|io|dev|local|internal|lan|corp|home|arpa|edu|gov|mil|"
    r"co|uk|de|fr|nl|eu|info|biz|xyz|site|online|tech|app|cloud)\b",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
# Credential / secret patterns -- high confidence, always blocked.
_SECRET_PATTERNS: List[tuple[str, str]] = [
    (r"(?i)(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|secret[_-]?key"
     r"|client[_-]?secret|private[_-]?key|password|passwd|pwd|credential)"
     r"\s*[:=]\s*[\"']?[^\"'\s,;}{]{6,}", DataCategory.CREDENTIAL),
    (r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", DataCategory.SECRET),
    (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", DataCategory.SECRET),  # AWS access key id
    (r"\bghp_[A-Za-z0-9]{36,}\b", DataCategory.TOKEN),  # GitHub token
    (r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", DataCategory.TOKEN),  # Slack token
    (r"\bsk-[A-Za-z0-9]{20,}\b", DataCategory.SECRET),  # OpenAI-style key
    (r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*\b", DataCategory.TOKEN),  # JWT
]
_PASSWORD_GENERIC_RE = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret|token)\b\s*[:=]\s*\S+"
)
_SESSION_COOKIE_RE = re.compile(
    r"(?i)\b(?:sessionid|jsessionid|phpsessid|csrftoken|auth_cookie|set-cookie)\b"
)


def _is_private_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved


def detect_category(text: str) -> List[str]:
    """Return the set of data categories present in a text value."""

    categories: Set[str] = set()
    if not text or not isinstance(text, str):
        return []

    # Secrets / credentials first (highest priority, always blocked).
    for pattern, category in _SECRET_PATTERNS:
        if re.search(pattern, text):
            categories.add(category)
    if _PASSWORD_GENERIC_RE.search(text):
        categories.add(DataCategory.CREDENTIAL)
    if _SESSION_COOKIE_RE.search(text):
        categories.add(DataCategory.SESSION_MATERIAL)

    # Internal network indicators.
    for match in _IPV4_RE.finditer(text):
        if _is_private_ip(match.group(0)):
            categories.add(DataCategory.INTERNAL_IP)
            break
    if _HOSTNAME_RE.search(text):
        categories.add(DataCategory.INTERNAL_HOSTNAME)
    if _URL_RE.search(text):
        categories.add(DataCategory.INTERNAL_DOMAIN_URL)

    return list(categories)


def _redact_text(text: str) -> str:
    """Replace restricted indicators in ``text`` with redaction placeholders."""

    result = text
    # Secrets -> fixed marker.
    for pattern, _category in _SECRET_PATTERNS:
        result = re.sub(pattern, "[REDACTED-SECRET]", result)
    result = _PASSWORD_GENERIC_RE.sub("[REDACTED-CREDENTIAL]", result)
    result = _SESSION_COOKIE_RE.sub("[REDACTED-SESSION]", result)
    # Private IPs.
    def _ip_repl(m: re.Match) -> str:
        return "[REDACTED-IP]" if _is_private_ip(m.group(0)) else m.group(0)
    result = _IPV4_RE.sub(_ip_repl, result)
    # URLs -> scheme stripped.
    result = _URL_RE.sub("[REDACTED-URL]", result)
    # Internal hostnames (best-effort).
    result = _HOSTNAME_RE.sub("[REDACTED-HOST]", result)
    return result


class EgressPolicy:
    """Cloud data-egress policy loaded from the administrator configuration."""

    def __init__(
        self,
        *,
        cloud_enabled: bool,
        cloud_approved: bool,
        allowed_restricted_categories: Set[str],
        redaction_policy: str = "redact",
    ) -> None:
        self.cloud_enabled = bool(cloud_enabled)
        self.cloud_approved = bool(cloud_approved)
        self.allowed_restricted = set(allowed_restricted_categories)
        self.redaction_policy = redaction_policy

    @classmethod
    def from_config(cls, config) -> "EgressPolicy":
        """Build a policy from an :class:`AIProviderConfig` row."""

        import json

        allowed: Set[str] = set()
        raw = getattr(config, "cloud_allowed_categories", None)
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, list):
                    allowed = {str(c) for c in parsed}
            except (ValueError, TypeError):
                logger.error("Malformed cloud_allowed_categories; treating as empty")
        return cls(
            cloud_enabled=bool(getattr(config, "cloud_enabled", False)),
            cloud_approved=bool(getattr(config, "cloud_approved", False)),
            allowed_restricted_categories=allowed,
            redaction_policy=getattr(config, "redaction_policy", "redact") or "redact",
        )

    def require_cloud_approval(self) -> None:
        """Fail closed if cloud processing is not explicitly enabled+approved."""

        if not self.cloud_enabled or not self.cloud_approved:
            raise CloudNotApprovedError(
                "Cloud AI processing requires explicit administrator enablement "
                "AND data-processing approval. Configuring an API key is not approval."
            )

    def _category_allowed(self, category: str) -> bool:
        # Public intelligence is allowed after approval.
        if category.startswith("public_"):
            return True
        # Blocked-by-default categories are NEVER allowed.
        if category in DataCategory.ALWAYS_BLOCKED:
            return False
        # Restricted categories allowed only if admin explicitly listed them.
        return category in self.allowed_restricted

    def evaluate_field(self, field_name: str, value: Any) -> ClassifiedValue:
        """Classify a single field and return a possibly-redacted value.

        Raises a fail-closed error when a blocked category is present or when
        redaction is required but impossible and policy is set to block.
        """

        if value is None:
            return ClassifiedValue(category="public_cve", value=None)

        # Non-string structured values (ints, floats, bools) are treated as
        # public metadata (scores, ports, counts) and never contain secrets.
        if isinstance(value, (int, float, bool)):
            return ClassifiedValue(category=DataCategory.PUBLIC_CVSS, value=value)

        text = value if isinstance(value, str) else str(value)
        categories = detect_category(text)

        # Field-name based classification: raw scanner artifact fields are
        # blocked by default no matter their content (defense in depth).
        if field_name in _RAW_ARTIFACT_FIELDS:
            return ClassifiedValue(
                category=DataCategory.RAW_SCANNER_ARTIFACT,
                value="[BLOCKED-SECRET]",
                is_secret=True,
            )

        if not categories:
            # No sensitive indicators detected; treated as safe descriptive text.
            return ClassifiedValue(category=DataCategory.PUBLIC_CVE, value=text)

        # Determine the most restrictive category present.
        blocked_present = [c for c in categories if c in DataCategory.ALWAYS_BLOCKED]
        restricted_present = [c for c in categories if c not in DataCategory.ALWAYS_BLOCKED]

        if blocked_present:
            # Credentials/secrets/raw artifacts are never transmitted.
            return ClassifiedValue(
                category=blocked_present[0],
                value="[BLOCKED-SECRET]",
                is_secret=True,
            )

        for category in restricted_present:
            if not self._category_allowed(category):
                if self.redaction_policy == "block":
                    raise RedactionRequiredError(
                        f"Field '{field_name}' contains restricted category "
                        f"'{category}' not allowed by policy and redaction is disabled."
                    )
                # Redact restricted content.
                return ClassifiedValue(
                    category=category,
                    value=_redact_text(text),
                )

        # All present categories are allowed; transmit as-is.
        return ClassifiedValue(category=restricted_present[0], value=text)


def evaluate_payload(
    payload: Dict[str, Any],
    policy: EgressPolicy,
) -> ClassificationResult:
    """Classify and sanitize an entire payload for cloud transmission.

    Returns a :class:`ClassificationResult` with the sanitized payload and the
    set of included/redacted/blocked categories. Fail closed on any policy
    error.

    Recurses into nested dicts/lists so nested secrets and restricted data
    cannot bypass classification by hiding inside a container.
    """

    result = ClassificationResult()
    result.sanitized = _evaluate_container(payload, policy, result)
    return result


def _evaluate_container(
    value: Any,
    policy: EgressPolicy,
    result: ClassificationResult,
    _depth: int = 0,
) -> Any:
    """Recursively classify a container/leaf value, preserving structure.

    Records category decisions into ``result`` and returns the sanitized
    structure (nested containers preserved).
    """

    if _depth > 16:
        # Fail closed on pathologically deep structures.
        result.blocked.add("excessive_nesting")
        return "[BLOCKED-DEEP]"

    if isinstance(value, dict):
        sanitized: Dict[str, Any] = {}
        for key, item in value.items():
            if isinstance(item, (dict, list, tuple)):
                sanitized[str(key)] = _evaluate_container(item, policy, result, _depth + 1)
            else:
                sanitized[str(key)] = _classify_leaf(str(key), item, policy, result)
        return sanitized
    elif isinstance(value, (list, tuple)):
        sanitized_list = []
        for index, item in enumerate(value):
            if isinstance(item, (dict, list, tuple)):
                sanitized_list.append(_evaluate_container(item, policy, result, _depth + 1))
            else:
                sanitized_list.append(_classify_leaf(f"[{index}]", item, policy, result))
        return sanitized_list
    else:
        return _classify_leaf("value", value, policy, result)


def _classify_leaf(
    field_name: str,
    value: Any,
    policy: EgressPolicy,
    result: ClassificationResult,
) -> Any:
    """Classify a single leaf value and record it in ``result``."""

    try:
        classified = policy.evaluate_field(field_name, value)
    except RedactionRequiredError:
        result.blocked.add(f"{field_name}:policy_block")
        raise
    except Exception as exc:  # noqa: BLE001 - fail closed
        raise PolicyError(f"Classification failed for field '{field_name}': {exc}") from exc

    sanitized_value = classified.value
    if classified.is_secret or (
        isinstance(sanitized_value, str) and "[REDACTED" in str(sanitized_value)
    ):
        result.redacted.add(classified.category)
    elif classified.is_secret or str(sanitized_value).startswith("[BLOCKED-SECRET"):
        result.blocked.add(classified.category)
    else:
        result.included.add(classified.category)
    return sanitized_value
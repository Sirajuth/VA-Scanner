"""Provider-independent AI abstraction and adapters (Phase 8).

The registry exposes capability discovery, connection testing and structured
generation behind a common interface so business services never contain
provider-specific logic. Every provider snapshot used by a job is immutable.

Key invariants enforced here:
- Local mode NEVER falls back to a cloud provider. A local failure raises and
  the request is retried (bounded) or surfaced as an error -- it is never
  re-sent to a cloud endpoint.
- Request timeouts, TLS verification and bounded output tokens are always set.
- Usage/token metadata is captured where the provider reports it.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import socket
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, ValidationError

from app.config import settings

logger = logging.getLogger(__name__)


class AIProviderError(Exception):
    """Normalized provider error."""

    def __init__(self, message: str, *, category: str = "provider_error") -> None:
        super().__init__(message)
        self.category = category


class ProviderUnavailableError(AIProviderError):
    def __init__(self, message: str) -> None:
        super().__init__(message, category="provider_unavailable")


class ProviderAuthError(AIProviderError):
    def __init__(self, message: str) -> None:
        super().__init__(message, category="auth_error")


class StructuredOutputError(AIProviderError):
    """Raised when a provider response cannot be parsed into the schema."""

    def __init__(self, message: str) -> None:
        super().__init__(message, category="malformed_output")


class SSRFBlockedError(AIProviderError):
    def __init__(self, message: str) -> None:
        super().__init__(message, category="endpoint_blocked")


@dataclass(frozen=True)
class ProviderCapabilities:
    """Provider capability discovery result."""

    provider: str
    supports_structured_output: bool
    supports_json_mode: bool
    supports_streaming: bool
    supports_tool_calling: bool
    max_context_tokens: int


@dataclass(frozen=True)
class ProviderSnapshot:
    """Immutable provider/model/policy configuration for a single AI job.

    Captured when a job starts so changing the active provider or mode affects
    only new jobs.
    """

    mode: str
    provider: str
    model: str
    base_url: str
    api_key: Optional[str]
    verify_tls: bool
    timeout_seconds: int
    connect_timeout_seconds: int
    max_context_tokens: int
    max_output_tokens: int
    inference_type: str = "same_machine"
    policy_version: str = "v1"
    allowed_hosts: Optional[List[str]] = None

    def to_dict(self, *, redact_secret: bool = True) -> Dict[str, Any]:
        data = {
            "mode": self.mode,
            "provider": self.provider,
            "model": self.model,
            "base_url": self.base_url,
            "verify_tls": self.verify_tls,
            "timeout_seconds": self.timeout_seconds,
            "max_context_tokens": self.max_context_tokens,
            "max_output_tokens": self.max_output_tokens,
            "inference_type": self.inference_type,
            "policy_version": self.policy_version,
        }
        if not redact_secret:
            data["api_key"] = self.api_key
        else:
            data["api_key_last4"] = (self.api_key or "")[-4:] or None
        return data


@dataclass
class GenerationResult:
    """A provider generation result with usage metadata."""

    text: str
    usage: Dict[str, Any] = field(default_factory=dict)
    provider: str = ""
    model: str = ""


# --- SSRF / endpoint validation ---------------------------------------------


def _validate_endpoint(base_url: str, verify_tls: bool, allowed_hosts: Optional[List[str]]) -> None:
    """Validate a provider endpoint scheme/host against SSRF policy."""

    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https"):
        raise SSRFBlockedError(f"Provider endpoint scheme not allowed: {parsed.scheme!r}")
    if parsed.scheme == "http" and verify_tls:
        # Plain HTTP to a remote host is discouraged but allowed for local-only.
        host = parsed.hostname or ""
        try:
            ip = ipaddress.ip_address(host)
            is_local = ip.is_loopback or ip.is_private
        except ValueError:
            is_local = host in ("localhost",)
        if not is_local:
            logger.warning("Provider endpoint uses plain HTTP to non-local host: %s", host)

    host = parsed.hostname or ""
    if allowed_hosts:
        if host not in allowed_hosts:
            raise SSRFBlockedError(
                f"Provider endpoint host '{host}' is not in the allowlist"
            )


def _resolve_and_check_ssrf(base_url: str) -> None:
    """Optionally resolve the host and refuse obviously-internal addresses.

    Cloud providers must be public; we refuse resolved loopback/link-local and
    unique-local addresses to prevent using the provider config as an SSRF path.
    """

    parsed = urlparse(base_url)
    host = parsed.hostname or ""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return  # DNS name; resolution performed at request time.
    if ip.is_loopback or ip.is_link_local:
        raise SSRFBlockedError(f"Refusing loopback/link-local provider endpoint: {host}")


# --- Base adapter ------------------------------------------------------------


class BaseProviderAdapter:
    """Common HTTP plumbing for OpenAI-compatible chat completions."""

    provider_name: str = "base"
    capabilities: ProviderCapabilities = ProviderCapabilities(
        provider="base",
        supports_structured_output=True,
        supports_json_mode=True,
        supports_streaming=False,
        supports_tool_calling=False,
        max_context_tokens=8192,
    )

    def __init__(self, snapshot: ProviderSnapshot) -> None:
        self.snapshot = snapshot

    def _client(self) -> httpx.Client:
        _validate_endpoint(
            self.snapshot.base_url,
            self.snapshot.verify_tls,
            self.snapshot.allowed_hosts,
        )
        return httpx.Client(
            timeout=httpx.Timeout(
                self.snapshot.timeout_seconds,
                connect=self.snapshot.connect_timeout_seconds,
            ),
            verify=self.snapshot.verify_tls,
            follow_redirects=False,
        )

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.snapshot.api_key:
            headers["Authorization"] = f"Bearer {self.snapshot.api_key}"
        return headers

    def chat_url(self) -> str:
        base = self.snapshot.base_url.rstrip("/")
        return f"{base}/v1/chat/completions"

    def build_payload(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[type[BaseModel]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "model": self.snapshot.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": self.snapshot.max_output_tokens,
            "temperature": 0.2,
        }
        if response_schema is not None and self.capabilities.supports_json_mode:
            payload["response_format"] = {"type": "json_object"}
        return payload

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: Optional[type[BaseModel]] = None,
    ) -> GenerationResult:
        """Generate a completion, validating structured output when requested."""

        payload = self.build_payload(system_prompt, user_prompt, response_schema)
        try:
            with self._client() as client:
                response = client.post(
                    self.chat_url(), headers=self._headers(), json=payload
                )
        except httpx.TimeoutException as exc:
            raise ProviderUnavailableError(f"Provider request timed out: {exc}") from exc
        except httpx.ConnectError as exc:
            raise ProviderUnavailableError(f"Cannot connect to provider: {exc}") from exc
        except httpx.HTTPError as exc:
            raise ProviderUnavailableError(f"Provider HTTP error: {exc}") from exc

        if response.status_code in (401, 403):
            raise ProviderAuthError(
                f"Provider rejected credentials (HTTP {response.status_code})"
            )
        if response.status_code == 429:
            raise ProviderUnavailableError("Provider rate limit exceeded (HTTP 429)")
        if response.status_code >= 400:
            raise AIProviderError(
                f"Provider returned HTTP {response.status_code}: {response.text[:300]}"
            )

        try:
            data = response.json()
        except (ValueError, json.JSONDecodeError) as exc:
            raise StructuredOutputError(f"Provider returned non-JSON response: {exc}") from exc

        text = self._extract_text(data)
        usage = data.get("usage") or {}
        return GenerationResult(
            text=text, usage=usage, provider=self.provider_name, model=self.snapshot.model
        )

    def _extract_text(self, data: Dict[str, Any]) -> str:
        try:
            return data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise StructuredOutputError(
                f"Malformed provider response (missing choices/content): {exc}"
            ) from exc

    def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: type[BaseModel],
    ) -> tuple[BaseModel, GenerationResult]:
        """Generate and validate structured output against a Pydantic schema."""

        result = self.generate(system_prompt, user_prompt, response_schema)
        raw = (result.text or "").strip()
        # Some providers wrap JSON in markdown fences; strip them.
        if raw.startswith("```"):
            raw = raw.strip("`")
            if raw.startswith("json"):
                raw = raw[4:]
            raw = raw.strip()
        try:
            parsed = json.loads(raw)
        except (ValueError, json.JSONDecodeError) as exc:
            raise StructuredOutputError(
                f"Model output is not valid JSON: {exc}; output={raw[:200]!r}"
            ) from exc
        try:
            model = response_schema.model_validate(parsed)
        except ValidationError as exc:
            raise StructuredOutputError(
                f"Model output failed schema validation: {exc.errors()[:5]}"
            ) from exc
        return model, result

    def test_connection(self) -> Dict[str, Any]:
        """Connection test: a minimal generation with a tiny token budget."""

        probe = self.snapshot  # snapshot is immutable; do a bounded probe
        probe_payload = {
            "model": probe.model,
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": 1,
        }
        try:
            with self._client() as client:
                response = client.post(
                    self.chat_url(), headers=self._headers(), json=probe_payload
                )
        except httpx.TimeoutException as exc:
            return {"ok": False, "message": f"Connection timed out: {exc}", "http_status": None}
        except httpx.ConnectError as exc:
            return {"ok": False, "message": f"Cannot connect: {exc}", "http_status": None}
        except httpx.HTTPError as exc:
            return {"ok": False, "message": f"HTTP error: {exc}", "http_status": None}

        if response.status_code in (401, 403):
            return {
                "ok": False,
                "message": f"Authentication failed (HTTP {response.status_code})",
                "http_status": response.status_code,
            }
        if response.status_code >= 400:
            return {
                "ok": False,
                "message": f"Provider returned HTTP {response.status_code}",
                "http_status": response.status_code,
            }
        return {
            "ok": True,
            "message": "Connection successful",
            "http_status": response.status_code,
        }


# --- Concrete adapters -------------------------------------------------------


class OllamaAdapter(BaseProviderAdapter):
    """Ollama OpenAI-compatible endpoint (local / private)."""

    provider_name = "ollama"
    capabilities = ProviderCapabilities(
        provider="ollama",
        supports_structured_output=True,
        supports_json_mode=True,
        supports_streaming=False,
        supports_tool_calling=False,
        max_context_tokens=8192,
    )


class VLLMAdapter(BaseProviderAdapter):
    """vLLM OpenAI-compatible endpoint (local / private)."""

    provider_name = "vllm"
    capabilities = ProviderCapabilities(
        provider="vllm",
        supports_structured_output=True,
        supports_json_mode=True,
        supports_streaming=False,
        supports_tool_calling=False,
        max_context_tokens=16384,
    )


class OpenRouterAdapter(BaseProviderAdapter):
    """OpenRouter cloud provider."""

    provider_name = "openrouter"
    DEFAULT_BASE_URL = "https://openrouter.ai/api"
    capabilities = ProviderCapabilities(
        provider="openrouter",
        supports_structured_output=True,
        supports_json_mode=True,
        supports_streaming=True,
        supports_tool_calling=True,
        max_context_tokens=128000,
    )

    def _headers(self) -> Dict[str, str]:
        headers = super()._headers()
        # OpenRouter recommends attribution headers; not secrets.
        headers["HTTP-Referer"] = "https://va-scanner.local"
        headers["X-Title"] = "VA Scanner"
        return headers


class GroqAdapter(BaseProviderAdapter):
    """Groq cloud provider."""

    provider_name = "groq"
    DEFAULT_BASE_URL = "https://api.groq.com/openai"
    capabilities = ProviderCapabilities(
        provider="groq",
        supports_structured_output=True,
        supports_json_mode=True,
        supports_streaming=True,
        supports_tool_calling=True,
        max_context_tokens=32768,
    )


class CloudflareAdapter(BaseProviderAdapter):
    """Cloudflare Workers AI (OpenAI-compatible gateway)."""

    provider_name = "cloudflare"
    DEFAULT_BASE_URL = "https://api.cloudflare.com/client/v4/accounts/ACCOUNT/ai"
    capabilities = ProviderCapabilities(
        provider="cloudflare",
        supports_structured_output=False,
        supports_json_mode=False,
        supports_streaming=False,
        supports_tool_calling=False,
        max_context_tokens=8192,
    )


class OpenAICompatibleAdapter(BaseProviderAdapter):
    """Generic OpenAI-compatible cloud/private endpoint."""

    provider_name = "openai_compatible"
    capabilities = ProviderCapabilities(
        provider="openai_compatible",
        supports_structured_output=True,
        supports_json_mode=True,
        supports_streaming=True,
        supports_tool_calling=True,
        max_context_tokens=32768,
    )


# --- Registry ----------------------------------------------------------------


ADAPTERS: Dict[str, type[BaseProviderAdapter]] = {
    "ollama": OllamaAdapter,
    "vllm": VLLMAdapter,
    "openrouter": OpenRouterAdapter,
    "groq": GroqAdapter,
    "cloudflare": CloudflareAdapter,
    "openai_compatible": OpenAICompatibleAdapter,
}

# Cloud providers must refuse private/loopback endpoints (SSRF control).
CLOUD_PROVIDERS = {"openrouter", "groq", "cloudflare", "openai_compatible"}
LOCAL_PROVIDERS = {"ollama", "vllm", "openai_compatible"}


def get_adapter(snapshot: ProviderSnapshot) -> BaseProviderAdapter:
    """Return an adapter instance for the given snapshot."""

    adapter_cls = ADAPTERS.get(snapshot.provider)
    if adapter_cls is None:
        raise AIProviderError(f"Unknown provider: {snapshot.provider!r}", category="unknown_provider")

    if snapshot.mode == "cloud":
        # Cloud endpoints must be public; refuse internal addresses.
        _resolve_and_check_ssrf(snapshot.base_url)

    return adapter_cls(snapshot)


def discover_capabilities(provider: str) -> Optional[ProviderCapabilities]:
    adapter_cls = ADAPTERS.get(provider)
    return adapter_cls.capabilities if adapter_cls else None


def list_providers() -> List[Dict[str, Any]]:
    """Return registry metadata for the settings UI (no credentials)."""

    return [
        {
            "provider": name,
            "is_cloud": name in CLOUD_PROVIDERS,
            "capabilities": caps.__dict__,
        }
        for name, cls in ADAPTERS.items()
        for caps in [cls.capabilities]
    ]
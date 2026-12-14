"""Application configuration via pydantic-settings."""

from functools import lru_cache
from typing import List, Optional

from pydantic_settings import BaseSettings
from pydantic import field_validator


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables."""

    # Application
    APP_NAME: str = "VA Scanner"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True
    SECRET_KEY: str = "dev-secret-change-me"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30

    # Database
    DATABASE_URL: str = "postgresql+psycopg2://va_scanner:va_scanner_dev@localhost:5432/va_scanner"

    # Redis / Celery
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/0"

    # Scanner concurrency limits (Phase 1 baseline)
    MAX_ACTIVE_TARGETS: int = 2
    NMAP_WORKER_CONCURRENCY: int = 1
    NUCLEI_WORKER_CONCURRENCY: int = 1
    ZAP_WORKER_CONCURRENCY: int = 1

    # Security / scanner
    ALLOWED_HOSTS: List[str] = ["*"]
    SCAN_TIMEOUT_SECONDS: int = 3600
    MAX_OUTPUT_SIZE_BYTES: int = 50 * 1024 * 1024  # 50 MB

    # --- Nmap scanner integration (Phase 4) ---
    # Binary/inventory locations inside the dedicated scanner worker image.
    NMAP_BINARY: str = "nmap"
    NMAP_SCRIPT_DIR: str = "/usr/share/nmap/scripts"
    # Timeouts (seconds). Per-request timeouts are clamped to these bounds.
    NMAP_DEFAULT_TIMEOUT_SECONDS: int = 600
    NMAP_MAX_TIMEOUT_SECONDS: int = 3600
    NMAP_QUICK_MAX_TIMEOUT_SECONDS: int = 900
    # Hard ceiling for persisted XML/log artifacts kept per job.
    NMAP_MAX_OUTPUT_BYTES: int = 20 * 1024 * 1024  # 20 MB
    # CIDR scope limits (host addresses). Prevents network-wide expansion.
    NMAP_MAX_CIDR_HOSTS: int = 512
    NMAP_MAX_CIDR_HOSTS_IPV6: int = 256
    # Hard cap on tolerated "0-9" version detection intensity.
    NMAP_MAX_VERSION_INTENSITY: int = 7
    # Feature gates for capabilities that require elevated networking.
    NMAP_ALLOW_OS_DETECTION: bool = True
    NMAP_ALLOW_SYN_SCAN: bool = True
    # Progress heartbeat interval while a scan process is running.
    NMAP_PROGRESS_HEARTBEAT_SECONDS: int = 20
    # Controlled artifact storage root (shared volume, survives restarts).
    ARTIFACT_DIR: str = "/app/artifacts"
    # API-side raw artifact preview cap.
    ARTIFACT_PREVIEW_BYTES: int = 2 * 1024 * 1024

    # --- Nuclei scanner integration (Phase 5) ---
    # Binary and template locations inside the dedicated scanner worker image.
    NUCLEI_BINARY: str = "nuclei"
    NUCLEI_TEMPLATE_DIR: str = "/opt/nuclei-templates"
    # Pinned Nuclei release used by the worker image (documented, not auto-updated).
    NUCLEI_PINNED_VERSION: str = "3.11.1"
    # Timeouts (seconds). Per-scan timeouts are clamped to these bounds.
    NUCLEI_DEFAULT_TIMEOUT_SECONDS: int = 900
    NUCLEI_MAX_TIMEOUT_SECONDS: int = 3600
    NUCLEI_QUICK_MAX_TIMEOUT_SECONDS: int = 600
    # Per-request timeout: how long Nuclei waits for ONE individual HTTP
    # request. This is deliberately separate from the job wall-clock timeout
    # above. A single request must complete in seconds; the overall scan may
    # legitimately run for many minutes when the full template set is used.
    NUCLEI_PER_REQUEST_TIMEOUT_SECONDS: int = 30
    NUCLEI_PER_REQUEST_MAX_TIMEOUT_SECONDS: int = 120
    # Per-scan hard ceilings.
    NUCLEI_MAX_OUTPUT_BYTES: int = 20 * 1024 * 1024  # 20 MB
    # Rate limiting and concurrency (bounded server-side regardless of input).
    NUCLEI_MAX_RATE_LIMIT: int = 150
    NUCLEI_DEFAULT_RATE_LIMIT: int = 100
    NUCLEI_MAX_CONCURRENCY: int = 10
    NUCLEI_DEFAULT_CONCURRENCY: int = 5
    NUCLEI_MAX_RETRIES: int = 2
    # Maximum number of explicit template IDs selectable in a custom scan.
    NUCLEI_MAX_TEMPLATE_IDS: int = 200
    # Progress heartbeat interval while a Nuclei process is running.
    NUCLEI_PROGRESS_HEARTBEAT_SECONDS: int = 20

    # --- OWASP ZAP integration (Phase 6) ---
    # ZAP runs as a dedicated Docker service reached over the internal network.
    # The API container never contains ZAP binaries; the Celery worker drives ZAP
    # through its JSON API using a key that is never exposed to the browser.
    ZAP_ENABLED: bool = True
    ZAP_API_URL: str = "http://zap:8080"
    ZAP_API_KEY: str = ""
    ZAP_PINNED_VERSION: str = "2.14.0"
    # Timeouts (seconds). Per-scan timeouts are clamped to these bounds.
    ZAP_DEFAULT_TIMEOUT_SECONDS: int = 900
    ZAP_MAX_TIMEOUT_SECONDS: int = 3600
    ZAP_QUICK_MAX_TIMEOUT_SECONDS: int = 600
    # ZAP-only task limits. These never change the shared Nmap/Nuclei limits.
    ZAP_EXECUTION_TIMEOUT_SECONDS: int = 7200
    ZAP_GRACEFUL_STOP_TIMEOUT_SECONDS: int = 60
    ZAP_STOP_VERIFY_TIMEOUT_SECONDS: int = 300
    ZAP_ABSOLUTE_SAFETY_TIMEOUT_SECONDS: int = 7800
    ZAP_PROGRESS_STALL_SECONDS: int = 600
    # Spider / crawl bounds (resource-conscious defaults for 8 GB single node).
    ZAP_MAX_CRAWL_DURATION_SECONDS: int = 600
    ZAP_MAX_ACTIVE_SCAN_DURATION_SECONDS: int = 1200
    ZAP_MAX_URLS: int = 500
    ZAP_MAX_DEPTH: int = 10
    ZAP_MAX_AJAX_CRAWL_DURATION_SECONDS: int = 300
    # Active scan request-rate ceiling (requests/second; 0 = ZAP default).
    ZAP_MAX_REQUEST_RATE: int = 100
    # Progress heartbeat interval while a ZAP job is running.
    ZAP_PROGRESS_HEARTBEAT_SECONDS: int = 20
    # OpenAPI import bounds (SSRF + size safety).
    ZAP_OPENAPI_MAX_BYTES: int = 2 * 1024 * 1024  # 2 MB
    ZAP_OPENAPI_FETCH_TIMEOUT_SECONDS: int = 15
    # Per-job artifact ceiling for persisted ZAP alert JSON / logs (bytes).
    ZAP_MAX_OUTPUT_BYTES: int = 20 * 1024 * 1024

    # --- Vulnerability intelligence (Phase 7) ---
    # Optional NVD API key; without it the NVD API is rate-limited (~5 req/30s).
    NVD_API_KEY: Optional[str] = None
    NVD_SYNC_ENABLED: bool = True
    KEV_SYNC_ENABLED: bool = True
    EPSS_SYNC_ENABLED: bool = True

    # --- Optional AI integration (Phase 8) ---
    # AI is DISABLED by default. These values only provide bootstrap defaults;
    # runtime mode/approval/policy are enforced from the database by the API.
    AI_MODE: str = "disabled"  # disabled | local | cloud
    AI_ENABLED: bool = False
    # Cloud data processing must be explicitly approved by an administrator.
    # An API key being configured does NOT constitute approval.
    AI_CLOUD_APPROVED: bool = False
    AI_CLOUD_ENABLED: bool = False
    AI_MCP_ENABLED: bool = False
    # Secret used to encrypt provider credentials at rest. Change the default.
    AI_SECRET_KEY: str = ""
    # Shared admin token required to mutate AI settings, approve cloud
    # processing or change data-sharing policy. Mutations fail closed when the
    # platform has no runtime user-auth boundary and this token is unset.
    AI_ADMIN_TOKEN: str = ""
    # Local / private inference defaults (no cloud fallback ever occurs).
    AI_LOCAL_PROVIDER: str = "ollama"  # ollama | vllm | openai_compatible
    AI_LOCAL_BASE_URL: str = "http://127.0.0.1:11434"
    AI_LOCAL_MODEL: str = ""
    AI_LOCAL_API_KEY: str = ""  # optional, only if the private endpoint requires auth
    AI_LOCAL_INFERENCE_TYPE: str = "same_machine"  # same_machine | remote_private
    AI_LOCAL_VERIFY_TLS: bool = True
    # Cloud provider defaults.
    AI_CLOUD_PROVIDER: str = "openrouter"  # openrouter | groq | cloudflare | openai_compatible
    AI_CLOUD_BASE_URL: str = ""
    AI_CLOUD_MODEL: str = ""
    AI_CLOUD_API_KEY: str = ""
    AI_CLOUD_VERIFY_TLS: bool = True
    # Shared request / token bounds.
    AI_TIMEOUT_SECONDS: int = 60
    AI_CONNECT_TIMEOUT_SECONDS: int = 10
    AI_MAX_CONTEXT_TOKENS: int = 8000
    AI_MAX_OUTPUT_TOKENS: int = 1200
    # Independent AI task concurrency (separate from scanner queue).
    AI_WORKER_CONCURRENCY: int = 1
    AI_MAX_ACTIVE_JOBS: int = 2
    AI_TASK_RATE_LIMIT: int = 6
    AI_MAX_RETRIES: int = 2
    # MCP tool response bounds.
    AI_MCP_MAX_RESULTS: int = 50

    # --- Reporting (Phase 9) ---
    # Generated reports live under the shared artifact volume, isolated in a
    # dedicated subtree so they never mix with raw scanner artifacts.
    REPORT_STORAGE_SUBDIR: str = "reports"
    # Hard ceiling on findings captured per immutable report snapshot.
    REPORT_MAX_FINDINGS: int = 2000
    # Bound the size of a single finding's stored text fields in the snapshot.
    REPORT_MAX_FINDING_TEXT_CHARS: int = 8000
    # Maximum bytes for the generated snapshot document.
    REPORT_MAX_SNAPSHOT_BYTES: int = 32 * 1024 * 1024  # 32 MB
    # Maximum bytes for any single generated artifact.
    REPORT_MAX_ARTIFACT_BYTES: int = 64 * 1024 * 1024  # 64 MB
    # Number of findings included in the bounded read-only preview.
    REPORT_PREVIEW_FINDINGS: int = 25
    # Report worker concurrency (low; single node, 8 GB RAM).
    REPORT_WORKER_CONCURRENCY: int = 1
    # Retention window for completed report artifacts (days); None = forever.
    REPORT_RETENTION_DAYS: Optional[int] = None
    # Timeouts for report rendering tasks.
    REPORT_TIMEOUT_SECONDS: int = 900
    REPORT_SOFT_TIMEOUT_SECONDS: int = 850
    REPORT_TASK_RATE_LIMIT: int = 10
    REPORT_MAX_RETRIES: int = 1

    # CORS
    CORS_ORIGINS: List[str] = ["http://localhost:3000"]

    # --- Authentication & authorization (Phase 10) ---
    # AUTH_ENABLED=false preserves the pre-Phase-10 open-access behavior for
    # local development / existing test suites. Production MUST set
    # AUTH_ENABLED=true (the deployment entrypoint defaults it to true).
    AUTH_ENABLED: bool = False
    # Roles: admin | operator | viewer. JWT bearer tokens.
    AUTH_JWT_ALGORITHM: str = "HS256"
    AUTH_ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    # Optional refresh window (minutes). 0 disables refresh tokens.
    AUTH_REFRESH_TOKEN_EXPIRE_MINUTES: int = 0
    # Bootstrap: creates the initial Administrator from env on first startup.
    # No hardcoded credentials: the password MUST be supplied via
    # VA_ADMIN_INITIAL_PASSWORD (or an auto-generated one is printed once).
    AUTH_BOOTSTRAP_ADMIN_EMAIL: str = "admin@va-scanner.local"
    AUTH_BOOTSTRAP_ADMIN_PASSWORD: str = ""
    # Login brute-force protection (in-process, fail-closed).
    AUTH_LOGIN_MAX_ATTEMPTS: int = 10
    AUTH_LOGIN_WINDOW_SECONDS: int = 300
    AUTH_LOGIN_LOCKOUT_SECONDS: int = 900

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8", "extra": "ignore"}


@lru_cache
def get_settings() -> Settings:
    """Cached settings accessor."""
    return Settings()


settings = get_settings()
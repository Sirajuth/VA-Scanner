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

    # CORS
    CORS_ORIGINS: List[str] = ["http://localhost:3000"]

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8", "extra": "ignore"}


@lru_cache
def get_settings() -> Settings:
    """Cached settings accessor."""
    return Settings()


settings = get_settings()
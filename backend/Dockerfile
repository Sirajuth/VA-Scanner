FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

ENV PYTHONPATH=/app
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY ./app /app/app
COPY alembic.ini /app/alembic.ini
COPY ./migrations /app/migrations

EXPOSE 8000

CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]

# ---------------------------------------------------------------------------
# Scanner execution image (Phase 4 + Phase 5).
#
# Only the Celery worker is built from this stage. It carries the Nmap binary,
# the NSE script inventory, the Nuclei binary and the Nuclei template inventory.
# The API container (base) intentionally does NOT contain scanner binaries,
# keeping the application surface minimal.
#
# Nmap needs raw sockets for OS detection and SYN scanning, so the worker is
# granted NET_RAW / NET_ADMIN / NET_BIND_SERVICE via Compose while every other
# capability is dropped and no-new-privileges is enabled.
#
# Nuclei is installed from the official projectdiscovery GitHub release at a
# PINNED version (NUCLEI_VERSION). Templates are downloaded once at build time
# from the official nuclei-templates repository; they are never fetched during a
# scan. To update, bump NUCLEI_VERSION / re-run the template download step and
# rebuild the image.
# ---------------------------------------------------------------------------
FROM base AS worker

ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_TEMPLATES_VERSION=10.5.3

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap unzip ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /app/artifacts \
    && nmap --version

# Install Nuclei from the official projectdiscovery release (pinned).
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
        amd64) nuclei_arch="linux_amd64" ;; \
        arm64) nuclei_arch="linux_arm64" ;; \
        *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    nuclei_url="https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_${nuclei_arch}.zip"; \
    curl -fsSL "$nuclei_url" -o /tmp/nuclei.zip; \
    unzip -o /tmp/nuclei.zip -d /usr/local/bin nuclei; \
    chmod +x /usr/local/bin/nuclei; \
    rm -f /tmp/nuclei.zip; \
    nuclei --version

# Install Nuclei templates (official repo, pinned) into the worker image.
# NOTE: stored under /opt (NOT /app) because ./backend:/app is bind-mounted in
# Compose, which would otherwise mask the templates baked into the image.
RUN set -eux; \
    mkdir -p /opt/nuclei-templates; \
    templates_url="https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.tar.gz"; \
    curl -fsSL "$templates_url" -o /tmp/templates.tar.gz; \
    tar -xzf /tmp/templates.tar.gz -C /tmp; \
    find /tmp -maxdepth 1 -type d -name 'nuclei-templates-*' -exec sh -c \
        'cp -r "$1"/. /opt/nuclei-templates/' _ {} \;; \
    rm -rf /tmp/templates.tar.gz /tmp/nuclei-templates-*; \
    test -d /opt/nuclei-templates/http || (echo "templates missing http dir" >&2; exit 1)

ENV NMAP_BINARY=/usr/bin/nmap \
    NMAP_SCRIPT_DIR=/usr/share/nmap/scripts \
    NUCLEI_BINARY=/usr/local/bin/nuclei \
    NUCLEI_TEMPLATE_DIR=/opt/nuclei-templates \
    NUCLEI_TEMPLATES_VERSION=${NUCLEI_TEMPLATES_VERSION} \
    ARTIFACT_DIR=/app/artifacts

# Fail the build early if the binaries or inventories are missing.
RUN test -x /usr/bin/nmap && test -d /usr/share/nmap/scripts \
    && ls /usr/share/nmap/scripts/*.nse > /dev/null \
    && test -x /usr/local/bin/nuclei \
    && test -d /opt/nuclei-templates/http

CMD ["sh", "-c", "celery -A app.workers.celery_app.app worker --beat --loglevel=info --concurrency=2 --queues=scans,intelligence,ai --hostname=worker-%h --max-tasks-per-child=100 --prefetch-multiplier=1 --time-limit=3600 --soft-time-limit=3500 --without-gossip --without-mingle --schedule=/tmp/celerybeat-schedule"]

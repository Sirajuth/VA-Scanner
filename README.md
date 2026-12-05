# VA Scanner — Vulnerability Assessment Platform

Self-hosted Vulnerability Assessment Platform inspired by professional tools such as Nessus. Built as a modular monolith with asynchronous scanner workers.

## Architecture

- **Frontend:** Next.js 14, TypeScript, Tailwind CSS
- **Backend:** Python, FastAPI, SQLAlchemy 2.0, Pydantic, Alembic
- **Database:** PostgreSQL 15
- **Queue/Broker:** Redis 7 + Celery
- **Scanner Integrations:** Nmap/NSE (Phase 4), Nuclei (Phase 5), OWASP ZAP (Phase 6).
- **Intelligence:** NVD, CWE, CISA KEV, FIRST EPSS (Phase 7).
- **AI/MCP:** Optional, disabled by default (Phase 8).
- **Reporting:** PDF, DOCX, CSV, XLSX (Phase 9).

## Hardware Target

8 CPU cores, 8 GB RAM, no GPU — single server deployed via Docker Compose on Windows/WSL2.

Resource limits are configured conservatively (2 GB backend, 512 MB Redis, 1 GB frontend, 768 MB report worker) and scanner worker concurrency starts at 1.

## Hardening & Release (Phase 10)

The platform implements a **JWT bearer authentication + role-based access control** boundary (admin / operator / viewer), an environment-driven administrator bootstrap (no hardcoded credentials), login rate limiting, security HTTP headers, and production doc gating.

- **Auth:** `AUTH_ENABLED=true` is **required in production**. Tokens are short-lived JWTs held in client memory (never `localStorage`). Reads require `viewer`; mutations require `operator`; AI/MCP/user administration requires `admin`.
- **Passwords:** bcrypt (72-byte inputs SHA-256 pre-hashed). The legacy `passlib[bcrypt]` dependency was incompatible with `bcrypt>=5` and has been replaced.
- **Docs:** `/docs`, `/redoc`, `/openapi.json` are disabled when `ENVIRONMENT=production`.
- **Backup/restore:** `scripts/backup.sh`, `scripts/verify_backup.sh`, `scripts/restore.sh` (checksummed manifest; restore drills into a disposable database).

Documentation:

- [Security model](docs/SECURITY.md) · [Security audit](docs/SECURITY_AUDIT_PHASE10.md)
- [Deployment](docs/DEPLOYMENT.md) · [Backup & restore](docs/BACKUP_RESTORE.md)
- [Operations runbook](docs/OPERATIONS_RUNBOOK.md) · [Release checklist](docs/RELEASE_CHECKLIST.md)
- [Resource benchmark](docs/RESOURCE_BENCHMARK_PHASE10.md)

**Production minimum env:** `ENVIRONMENT=production`, `DEBUG=false`, `AUTH_ENABLED=true`, unique `SECRET_KEY`, strong `POSTGRES_PASSWORD`, generated `ZAP_API_KEY` / `AI_ADMIN_TOKEN` / `AI_SECRET_KEY`, and `postgres`/`redis` ports **not** published to the host.

## Reporting (Phase 9)

Assessment data is transformed into professional, reproducible, exportable reports. Reports are generated **asynchronously** on a dedicated `report_worker` (Celery queue `reports`), isolated from scanner capacity so report rendering never consumes scanner worker slots.

- **Report types:** Campaign Assessment, Executive Summary, Technical, Finding Export.
- **Output formats:** PDF (ReportLab), DOCX (python-docx), CSV, XLSX (openpyxl) — all rendered from the **same validated snapshot**.
- **Immutable snapshot:** Generation captures a bounded, checksummed snapshot (`snapshot.json`, ≤ 2000 findings) under the private storage root `ARTIFACT_DIR/reports/<report_id>/`. Editing a source finding never changes an already-completed report; regeneration creates a **new version**.
- **Versioning:** Version numbers increment per (campaign, report_type) under a PostgreSQL advisory lock + partial unique index.
- **Statuses:** queued → processing → completed / failed / cancelled (with cancel, retry, bounded retries, stale-job recovery).
- **Spreadsheets:** CSV/XLSX cells beginning with `= + - @` are neutralized against formula injection.
- **Download security:** controlled endpoints, content-disposition + SHA-256 headers, internal filesystem paths never exposed, path-traversal blocked, cross-report artifact isolation.
- **AI:** fully optional — deterministic remediation/references are used and reports work with AI disabled.

Key API endpoints (under `/api/v1/reports`): `POST` create, `GET` list, `GET /{id}`, `POST /{id}/cancel`, `POST /{id}/retry`, `GET /{id}/download/{format}`, `GET /{id}/preview`, `GET /{id}/snapshot`, `GET /dashboard`, `GET /formats`, `GET /templates`.

New env knobs (see `.env.example`): `REPORT_MAX_FINDINGS`, `REPORT_MAX_SNAPSHOT_BYTES`, `REPORT_MAX_ARTIFACT_BYTES`, `REPORT_PREVIEW_FINDINGS`, `REPORT_WORKER_CONCURRENCY`, `REPORT_TIMEOUT_SECONDS`, `REPORT_MAX_RETRIES`.

## Directory Structure

```text
VA-Scanner/
├── docker-compose.yml            # Root orchestration (PostgreSQL, Redis, backend, frontend)
├── .env.example                  # Environment variable template
├── PROMPT.md                     # Authoritative project specification
├── README.md
├── backend/
│   ├── Dockerfile
│   ├── alembic.ini               # Alembic migration config
│   ├── alembic/env.py            # Alembic runtime environment
│   ├── alembic/script.py.mako    # Migration template
│   ├── alembic/versions/
│   │   ├── __init__.py
│   │   └── 0001_initial_schema.py
│   ├── requirements.txt
│   └── app/
│       ├── __init__.py
│       ├── config.py             # Pydantic settings
│       ├── main.py               # FastAPI app factory
│       ├── db/
│       │   ├── __init__.py
│       │   └── session.py        # Engine, session, get_db dependency
│       ├── models/
│       │   ├── __init__.py
│       │   ├── base.py           # Base, TimestampMixin, UUIDMixin
│       │   ├── user.py           # User
│       │   ├── asset.py          # Asset
│       │   ├── campaign.py       # AssessmentCampaign, CampaignTarget
│       │   └── scan.py           # ScanJob, ScanEvent
│       └── api/
│           ├── __init__.py
│           ├── api_router.py
│           └── health.py         # /health, /health/db, /health/redis, /health/ready
└── frontend/
    ├── package.json
    ├── next.config.js
    ├── tailwind.config.js
    ├── postcss.config.js
    ├── tsconfig.json
    ├── .env.local.example
    ├── .gitignore
    ├── app/
    │   ├── globals.css
    │   ├── layout.tsx
    │   ├── page.tsx              # Dashboard shell
    │   └── api.ts                # API client
    └── app/{campaigns,queue,vulnerabilities,assets,knowledge-base,reports,integrations,settings}/page.tsx
    └── components/
        ├── DashboardShell.tsx
        ├── Sidebar.tsx
        ├── Topbar.tsx
        └── HealthStatus.tsx
```

## Phase 1 — Foundation (Implemented)

- Repository structure (backend + frontend)
- Docker Compose core (PostgreSQL, Redis, backend, frontend) with resource limits
- FastAPI application with health-check endpoints
- SQLAlchemy 2.0 configuration + Alembic migrations
- Initial database models: User, Asset, AssessmentCampaign, CampaignTarget, ScanJob, ScanEvent
- Next.js dashboard shell with navigation and health status widget
- `.env.example` and README

## Setup

### Prerequisites

Docker Desktop with WSL2 backend (Windows) or Docker Engine (Linux), plus `docker compose`.

Python and Node.js are optional when running through Docker; the images install their own dependencies.

### 1. Clone and configure

```powershell
cp .env.example .env
cp frontend/.env.local.example frontend/.env.local
# Edit .env if you need to change passwords, ports, or concurrency.
```

### 2. Start the application

```powershell
docker compose up -d --build
```

This builds and starts PostgreSQL, Redis, the FastAPI backend, and the Next.js frontend.

### 3. Run database migrations

Migrations run automatically on backend startup via `alembic upgrade head`. To run manually:

```powershell
docker compose exec backend alembic upgrade head
```

## Verification

| Service | Command / URL | Expected |
|---------|---------------|----------|
| Backend | `GET http://localhost:8000/` | JSON with name/version |
| DB health | `GET http://localhost:8000/api/v1/health/db` | `{"status": "ok", "database": "connected"}` |
| Redis health | `GET http://localhost:8000/api/v1/health/redis` | `{"status": "ok", "redis": "connected"}` |
| Readiness | `GET http://localhost:8000/api/v1/health/ready` | `{"status": "ready"}` |
| Frontend | `http://localhost:3000` | Dashboard shell loads |
| DB shell | `docker compose exec postgres psql -U va_scanner -d va_scanner` | PostgreSQL prompt |
| Redis ping | `docker compose exec redis redis-cli ping` | `PONG` |

### Backend logs

```powershell
docker compose logs -f backend
```

### Run backend tests

```powershell
docker compose exec backend pytest -q
```

## Environment Variables

Copy `.env.example` to `.env`. Key variables:

- `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_PORT`
- `DATABASE_URL` — SQLAlchemy async/sync URL for the backend
- `REDIS_URL`, `REDIS_PORT`
- `SECRET_KEY` — change the dev default in production
- `MAX_ACTIVE_TARGETS` (default `2`), `NMAP_WORKER_CONCURRENCY` (default `1`), `NUCLEI_WORKER_CONCURRENCY` (default `1`), `ZAP_WORKER_CONCURRENCY` (default `1`)
- `NEXT_PUBLIC_API_URL` (frontend), `BACKEND_PORT`, `FRONTEND_PORT`

## Security Notes

- This platform is for authorized security assessments only.
- ZAP, Greenbone, and local AI inference are disabled by default in Phase 1.
- Secrets must be provided via environment variables — never hardcoded.

## Optional AI Integration (Phase 8)

AI is an **optional advisory layer** and is **disabled by default**. Core scanning,
normalization, vulnerability intelligence and deterministic risk calculations are
fully functional with AI off. AI never overwrites scanner evidence, CVE/CWE IDs,
CVSS, EPSS, KEV status, verification state or deterministic severity.

### Operating modes

| Mode | Behavior |
|------|----------|
| `disabled` | Default. No provider calls, no AI jobs. Analysis endpoints return `409`. |
| `local` | Same-machine (Ollama/vLLM) or remote private OpenAI-compatible endpoint. **Never** falls back to cloud. |
| `cloud` | OpenRouter / Groq / Cloudflare Workers AI / generic OpenAI-compatible. Requires explicit enablement **AND** approval. |

### Local / private inference

Point the platform at a private inference endpoint you control — no GPU or local
model runtime is required, and no model weights are downloaded automatically.

```bash
# Example: remote private Ollama on the org network
AI_MODE=local
AI_LOCAL_PROVIDER=ollama
AI_LOCAL_BASE_URL=https://ai.internal.example:11434
AI_LOCAL_MODEL=llama3
AI_LOCAL_INFERENCE_TYPE=remote_private
```

Connection and request timeouts, TLS verification and bounded output tokens are
enforced server-side. Local failures return an error (with bounded retries) —
the request is **never** re-sent to a cloud provider.

### Cloud approval and data privacy

Cloud processing is denied until an administrator explicitly sets **both**
enablement and approval (configuring an API key is *not* approval). Approval
requires `confirmation=CONFIRM`:

```bash
curl -X PUT http://localhost:8000/api/v1/ai/config/cloud/approval \
  -H "X-AI-Admin-Token: $AI_ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"enabled": true, "approved": true, "confirmation": "CONFIRM", "allowed_categories": ["public_cve"]}'
```

A server-side **data classification and egress policy** runs before any request
is serialized to a provider:

- **Allowed after policy evaluation:** public CVE/CWE, CVSS, EPSS, KEV, vendor
  advisories, public references, and (optionally) product/version info.
- **Restricted by default (redacted or blocked):** internal IPs, hostnames,
  internal domains/URLs, asset/org identifiers, network topology, scan metadata.
- **Always blocked (even if "allowed"):** raw scanner artifacts, credentials,
  API keys, tokens, session material, personal data.

Redaction happens on the backend **before** serialization. Policy evaluation
fails closed.

### Provider credentials and secrets

Provider API keys are stored **encrypted at rest** (Fernet via `AI_SECRET_KEY`)
and are never returned by the API — only a `configured` flag and last-4. AI
administration mutations require the `X-AI-Admin-Token` header and **fail
closed (403)** when `AI_ADMIN_TOKEN` is unset.

### Prompt-injection protection

All scanner evidence, banners, web content, filenames and hostnames are treated
as untrusted data, wrapped in explicit delimiters and separated from model
instructions. The AI has no tools — no shell, SQL, filesystem, environment or
network access — and cannot launch scans or change security configuration.

### Resource requirements

For the 8 CPU / 8 GB target, AI tasks run on a **dedicated Celery `ai` queue**
isolated from scanner workers, with concurrency 1 and a bounded number of
concurrent jobs (`AI_MAX_ACTIVE_JOBS=2`). No local LLM container is added to
Docker Compose, and no model weights are downloaded. Remote private inference is
the recommended path when the VAP host cannot comfortably run a model.

### API surface

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/v1/ai/config` | Current AI configuration (no secrets) |
| GET | `/api/v1/ai/providers` | Provider registry + capabilities |
| PUT | `/api/v1/ai/config/mode` | Select mode (admin) |
| PUT | `/api/v1/ai/config/local` | Configure local/private provider (admin) |
| PUT | `/api/v1/ai/config/cloud` | Configure cloud provider (admin) |
| PUT | `/api/v1/ai/config/cloud/approval` | Enable + approve cloud (admin) |
| PUT | `/api/v1/ai/config/cloud/policy` | Data-sharing / redaction policy (admin) |
| PUT | `/api/v1/ai/config/limits` | Token / concurrency limits (admin) |
| POST | `/api/v1/ai/config/test?mode=` | Connection test (admin) |
| POST | `/api/v1/ai/analyze` | Request an AI analysis (202 + job) |
| GET | `/api/v1/ai/jobs/{id}` | Job status |
| GET | `/api/v1/ai/jobs/{id}/result` | Structured advisory result + provenance |
| POST | `/api/v1/ai/jobs/{id}/cancel` | Cancel a job |
| GET | `/api/v1/ai/audit` | AI audit history |
| GET | `/api/v1/mcp/tools` | MCP read-only tool allowlist |
| POST | `/api/v1/mcp/invoke` | Invoke an MCP tool |
| PUT | `/api/v1/mcp/config` | Enable/disable MCP (admin) |

## MCP (Model Context Protocol)

MCP is an optional, read-only tool-integration layer — separate from inference.
When enabled it exposes a narrow allowlist of read-only tools
(`lookup_cve`, `lookup_cwe`, `lookup_product_version`, `lookup_patch_guidance`,
`get_asset_details`, `get_findings`, `get_vulnerability_references`,
`get_scan_summary`) that reuse existing service-layer logic. Every call is
input-validated, bounded, redacted and audited. MCP cannot launch scans or
mutate configuration, and the platform is fully usable when MCP is disabled.

## Known limitations (Phase 8)

- There is no runtime user-authentication boundary in this deployment; AI
  administration is protected by the shared `AI_ADMIN_TOKEN` (fail-closed).
- Live external provider connectivity (OpenRouter / Groq / Cloudflare / a real
  private Ollama or vLLM endpoint) is **not verified**; automated tests mock
  provider HTTP responses.
- MCP is exposed over the existing REST API rather than a standalone MCP server
  transport (e.g. stdio/SSE); the tool semantics and boundaries are equivalent.
- AI results are advisory and clearly labelled; they are never authoritative.

## Next Steps (Phase 2)

Asset CRUD, Campaign CRUD, campaign target management, target validation, and campaign detail pages.

## License

Internal / proprietary — for authorized security assessment use.
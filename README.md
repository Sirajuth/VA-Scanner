# VA Scanner — Vulnerability Assessment Platform

Self-hosted Vulnerability Assessment Platform inspired by professional tools such as Nessus. Built as a modular monolith with asynchronous scanner workers.

## Architecture

- **Frontend:** Next.js 14, TypeScript, Tailwind CSS
- **Backend:** Python, FastAPI, SQLAlchemy 2.0, Pydantic, Alembic
- **Database:** PostgreSQL 15
- **Queue/Broker:** Redis 7 + Celery
- **Scanner Integrations:** Nmap/NSE (Phase 4), Nuclei (Phase 5). Planned: OWASP ZAP, testssl.sh

## Hardware Target

8 CPU cores, 8 GB RAM, no GPU — single server deployed via Docker Compose on Windows/WSL2.

Resource limits are configured conservatively (2 GB backend, 512 MB Redis, 1 GB frontend) and scanner worker concurrency starts at 1.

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

## Next Steps (Phase 2)

Asset CRUD, Campaign CRUD, campaign target management, target validation, and campaign detail pages.

## License

Internal / proprietary — for authorized security assessment use.
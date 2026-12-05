# Deployment Guide

Production deployment of the self-hosted Vulnerability Assessment Platform.

## Prerequisites

- Docker Desktop with WSL2 backend (Windows) or Docker Engine (Linux).
- `docker compose` v2 available.
- 8 CPU cores, 8 GB RAM recommended (see `docs/RESOURCE_BENCHMARK_PHASE10.md`).
- Outbound network for image pulls and (optionally) NVD/CISA/EPSS intel sync.

## 1. Obtain the source

```bash
git clone <repo-url> VA-Scanner
cd VA-Scanner
```

## 2. Configure environment

```bash
cp .env.example .env
```

Edit `.env` and set at minimum:

```bash
ENVIRONMENT=production
DEBUG=false
AUTH_ENABLED=true
SECRET_KEY=<generated>
POSTGRES_PASSWORD=<strong>
ZAP_API_KEY=<generated>
AI_ADMIN_TOKEN=<generated>
AI_SECRET_KEY=<generated>
AI_MODE=disabled            # enable deliberately, never by accident
AUTH_BOOTSTRAP_ADMIN_PASSWORD=<choose-or-leave-blank-to-autogenerate>
```

Generate each secret (never reuse an example value):

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

## 3. Harden network exposure (production)

Edit `docker-compose.yml` and **remove the `ports:` publication** for `postgres`
and `redis` so they are reachable only on the internal `va_network` bridge.
Keep only `backend` (8000) and `frontend` (3000) published, ideally behind a
TLS-terminating reverse proxy.

## 4. Build and start

The production backend command must NOT use `--reload`. Override the command
and disable the bind-mount hot-reload in production, e.g. via a Compose
override file (`docker-compose.prod.yml`):

```yaml
services:
  backend:
    command: sh -c "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"
    volumes:
      - scanner_artifacts:/app/artifacts   # drop the ./backend:/app bind mount
  frontend:
    command: sh -c "npm run build && npm run start"
```

Start:

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```

This builds the backend, scanner worker (`worker` stage: Nmap + Nuclei), report
worker, and frontend, runs `alembic upgrade head`, and applies the RBAC
migration.

## 5. Retrieve the bootstrap administrator

When `AUTH_ENABLED=true` and no admin exists, one is created at backend startup:

```bash
docker compose logs backend | grep "BOOTSTRAP ADMIN"
```

- If you set `AUTH_BOOTSTRAP_ADMIN_PASSWORD`, log in with it.
- Otherwise the log contains a one-time generated password. Store it securely;
  it is never shown again.

Then log in and rotate the password:

```bash
TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@va-scanner.local","password":"<retrieved-or-chosen>"}' \
  | python -c "import sys,json;print(json.load(sys.stdin)['access_token'])")
curl -X POST http://localhost:8000/api/v1/auth/change-password \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"current_password":"<old>","new_password":"<new-strong-password>"}'
```

Create operator/viewer accounts as needed (`POST /api/v1/auth/users`, admin
only). Do not share the admin account.

## 6. Verify health

```bash
curl -s http://localhost:8000/api/v1/health/db
curl -s http://localhost:8000/api/v1/health/redis
curl -s http://localhost:8000/ | head
docker compose ps
```

Frontend: open `http://localhost:3000` (or your configured `FRONTEND_PORT`) and
log in.

## 7. Post-deploy checks

- `docker compose ps` — all services healthy.
- `docker compose logs celery_worker` — no import errors.
- Only `backend`/`frontend` ports reachable from outside.
- `AUTH_ENABLED` is `true` and an unauthenticated request to `/api/v1/campaigns`
  returns `401`.

## Rollback

Database migrations are forward-only in practice. To roll back application code,
redeploy the previous image/tag. If a migration must be reverted, use
`alembic downgrade` **from a backup-restored database**, never on the live one.
See `docs/BACKUP_RESTORE.md` and `docs/RELEASE_CHECKLIST.md`.
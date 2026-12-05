# Release Checklist

Complete before promoting a build to a controlled self-hosted deployment.

## Versioning

- Application version is declared in `backend/app/main.py` (`version="0.1.0"`)
  and echoed by `GET /`.
- Schema evolution is tracked by Alembic revisions
  (`backend/migrations/versions/`). The current head is the authoritative schema
  state recorded in backups (`manifest.json` → `alembic_revision`).

## Pre-release

- [ ] `git status` clean; all Phase work committed.
- [ ] Backend regression: `docker compose exec -T backend pytest -q` — all pass.
- [ ] Frontend TypeScript: `npm run build` (or `tsc --noEmit`) — passes.
- [ ] Frontend lint: `npm run lint` — passes or existing warnings documented.
- [ ] Frontend production build passes.
- [ ] Migration applies cleanly against a copy of production data.
- [ ] `scripts/backup.sh` + `scripts/verify_backup.sh` succeed immediately
      before upgrade.

## Security gate

- [ ] `ENVIRONMENT=production`, `DEBUG=false`, `AUTH_ENABLED=true`.
- [ ] Fresh `SECRET_KEY`, `ZAP_API_KEY`, `AI_ADMIN_TOKEN`, `AI_SECRET_KEY`,
      strong `POSTGRES_PASSWORD` (no example/`dev` values).
- [ ] `postgres`/`redis` ports NOT published to the host.
- [ ] Bootstrap admin password retrieved from logs and rotated.
- [ ] Only `backend`/`frontend` reachable; TLS in front if exposed.
- [ ] `AI_MODE=disabled` unless cloud AI was deliberately approved.
- [ ] No secrets in frontend bundle; `.env` not committed.
- [ ] Unauthenticated request to `/api/v1/campaigns` returns `401`.
- [ ] Review `docs/SECURITY_AUDIT_PHASE10.md` — no open Critical/High.

## Upgrade procedure

```bash
scripts/backup.sh                      # 1. backup
scripts/verify_backup.sh backups/<TS>  # 2. validate
git pull                               # 3. new code
docker compose build                   # 4. build images
docker compose up -d                   # 5. migrate + start (entrypoint runs alembic)
curl -s http://localhost:8000/api/v1/health/db   # 6. verify
```

## Rollback limitations

- Application code: redeploy the previous image/tag (stateless API).
- Database: migrations are **forward-only in practice**. There is no automatic
  downgrade path for live data. To roll back a schema change, restore a
  pre-upgrade backup into a disposable environment, validate, then promote it —
  never run `alembic downgrade` on production data.
- Redis: disposable; no rollback needed.

## Known issues / limitations (Phase 10)

- Scanner throughput under 5-10 simultaneous live scan targets was not
  benchmarked with live scans (no external scanning performed). Safe
  concurrency remains the existing 2-concurrent-target configuration.
- `@app.on_event("startup")` is used for admin bootstrap (deprecated by FastAPI
  in favor of lifespan handlers). Functional, but should migrate to `lifespan`
  in a future release.
- In-process login rate limiter and auth are per-process; a multi-replica API
  deployment would need a shared store for global rate limiting.
- The frontend holds the JWT in memory only (not `localStorage`); a page reload
  requires re-login unless a refresh-token flow is enabled.
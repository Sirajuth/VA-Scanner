# Operations Runbook

Day-to-day operational procedures for a running VA-Scanner deployment.

## Service topology

| Service | Container | Role |
|---|---|---|
| backend | `va_backend` | FastAPI API (port 8000) |
| frontend | `va_frontend` | Next.js UI (port 3000) |
| postgres | `va_postgres` | authoritative datastore |
| redis | `va_redis` | Celery broker/cache (not authoritative) |
| celery_worker | `va_celery_worker` | scans + intelligence + AI queues |
| report_worker | `va_report_worker` | reports queue (isolated) |
| zap | `va_zap` | OWASP ZAP DAST engine (internal only) |

## Starting / stopping

```bash
docker compose up -d          # start all
docker compose stop           # stop (keeps containers/volumes)
docker compose restart backend report_worker   # restart specific services
docker compose down           # remove containers (KEEPS named volumes)
# NEVER: docker compose down -v   (destroys data volumes)
```

## Logs

```bash
docker compose logs -f backend
docker compose logs -f celery_worker
docker compose logs -f report_worker
docker compose logs --tail=200 backend | grep -i error
```

## Health checks

```bash
curl -s http://localhost:8000/api/v1/health/db     # {"status":"ok",...}
curl -s http://localhost:8000/api/v1/health/redis
curl -s http://localhost:8000/
docker compose ps                                  # all should be healthy
```

With auth enabled, most data endpoints require a token; the `/health` endpoints
are intentionally unauthenticated for orchestrator probes.

## Worker health & queues

```bash
# Scan queue depth / stats
curl -s http://localhost:8000/api/v1/scans/queue/stats
# Report dashboard (queued/processing/completed/failed/cancelled)
curl -s http://localhost:8000/api/v1/reports/dashboard
# AI job status
curl -s http://localhost:8000/api/v1/ai/jobs/<id>
```

Celery workers register on startup. A worker that is `Up` but not consuming is
revealed by tasks piling up in `queued` with no corresponding worker activity —
restart the worker:

```bash
docker compose restart celery_worker report_worker
```

## Monitoring disk usage

```bash
docker system df                     # images/containers/volumes/build cache
docker run --rm -v va-scanner_scanner_artifacts:/data alpine du -sh /data
```

The **Build Cache** is usually the largest reclaimable item. Prune it
periodically — but **NEVER** `docker system prune` (it can remove named volumes
and destroy data):

```bash
docker builder prune -f              # safe: only build cache
```

Artifact growth is bounded by per-scan/report byte ceilings. Investigate sudden
growth by listing the largest artifacts in the volume.

## Scanner templates

Nmap NSE and Nuclei templates are baked into the scanner worker image (pinned
versions). To update templates, bump the pinned versions in the `Dockerfile`
and rebuild:

```bash
docker compose build celery_worker && docker compose up -d celery_worker
```

Verify catalogs after update: `GET /api/v1/nmap/nse-catalog`,
`GET /api/v1/nuclei/templates/catalog`.

## Intelligence synchronization

Synchronization (NVD/CISA KEV/FIRST EPSS/CWE) runs on Celery beat schedules.
Trigger manually / inspect history:

```bash
curl -X POST http://localhost:8000/api/v1/intelligence/sync \
  -H 'Content-Type: application/json' -d '{"provider":"nvd","sync_type":"incremental"}'
curl -s http://localhost:8000/api/v1/intelligence/sync/history
curl -s http://localhost:8000/api/v1/intelligence/status
```

Avoid running full (non-incremental) syncs routinely; they are large and slow.
Do not run multiple overlapping syncs for the same provider (a guard exists).

## Managing reports

```bash
curl -s http://localhost:8000/api/v1/reports/dashboard
curl -s http://localhost:8000/api/v1/reports?status=failed
curl -X POST http://localhost:8000/api/v1/reports/<id>/retry
curl -X POST http://localhost:8000/api/v1/reports/<id>/cancel
```

Failed reports expose safe error information; use `retry` to requeue (bounded
retries). Reports stuck in `processing` are auto-recovered to `failed` by a
periodic task after a staleness threshold.

## Handling failed tasks

1. Identify the failed task (queue stats / report dashboard / AI job).
2. Read its safe error message via the status endpoint.
3. For transient causes (provider timeout, temporary resource pressure), use the
   `retry` endpoint.
4. For scanner failures, inspect the scan events and preserved partial
   artifacts; the scan can be retried.
5. Stale jobs (worker crash, Redis interruption) are recovered by the
   reconciliation/stale-recovery tasks; verify counts return to expected states.

Never restart Redis with the assumption it holds state — all authoritative state
is in PostgreSQL.

## Backup scheduling

Run `scripts/backup.sh` on a schedule (cron/Task Scheduler) to an off-host
location, and validate periodically with `scripts/verify_backup.sh`. See
`docs/BACKUP_RESTORE.md`.
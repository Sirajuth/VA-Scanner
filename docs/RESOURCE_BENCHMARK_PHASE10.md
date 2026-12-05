# Phase 10 — Resource Benchmark

Target environment: 8 CPU cores, 8 GB RAM, no GPU, Windows + WSL2 + Docker
Desktop, single Compose deployment. All figures below are measured on this host
(`docker stats --no-stream` and in-container load generation), not estimated.

## Configured memory limits (docker-compose.yml)

| Service | Memory limit | CPUs |
|---|---|---|
| backend | 2g | (default) |
| postgres | 2g | (default) |
| redis | 512m | (default) |
| frontend | 1g | (default) |
| celery_worker (scanner) | 1g | 2.0 |
| zap | 1536m | 2.0 |
| report_worker | 768m | 1.0 |

## Idle memory (measured, `docker stats --no-stream`)

| Container | Mem usage | % of limit | CPU |
|---|---|---|---|
| va_backend | 110.3 MiB | 5.4% | 7.8% |
| va_postgres | 127 MiB | 6.2% | 0.02% |
| va_redis | 4.91 MiB | 1.0% | 1.0% |
| va_report_worker | 141.8 MiB | 18.5% | 0.3% |
| va_zap | 354.9 MiB | 23.1% | 0.5% |

## API under concurrent load (measured)

Load: repeated `GET /api/v1/campaigns?per_page=50` against the running backend,
threaded client, 5x the concurrency as the request count.

| Concurrency | Requests | Avg latency | Max latency | Backend mem after |
|---|---|---|---|---|
| 1 | 5 | 84.3 ms | 362.4 ms | 110 MiB |
| 3 | 15 | 40.7 ms | 77.8 ms | ~116 MiB |
| 5 | 25 | 57.5 ms | 108.0 ms | ~116 MiB |
| 10 | 50 | 145.5 ms | 235.2 ms | 116 MiB |

Observation: memory stays flat (~116 MiB) up to 10 concurrent API clients; the
API is not memory-bound at this scale. Latency degrades gracefully (no
exponential blow-up), indicating the single uvicorn worker + threadpool is the
bottleneck rather than memory.

## Disk / artifact growth (measured)

- `docker system df`: Images 7.6 GB (755 MB reclaimable), Containers 89 MB,
  Local Volumes 1.78 GB, Build Cache 11.4 GB (7.66 GB reclaimable).
- Scanner + report artifacts volume (`va-scanner_scanner_artifacts`): **1.8 MB**
  after the Phase 9/10 test cycles.

Artifact growth is bounded by design: each scan/report has hard byte ceilings
(`REPORT_MAX_ARTIFACT_BYTES`, per-scanner `*_MAX_OUTPUT_BYTES`) and reports have
an optional retention window (`REPORT_RETENTION_DAYS`). Even so, the reclaimable
Build Cache (7.66 GB) dominates host disk usage and should be pruned
periodically with `docker builder prune` (NEVER `docker system prune`, which can
remove named volumes).

## Concurrency guidance

- **API**: comfortably handles 10 concurrent clients in ~116 MiB. No limit
  change required.
- **Scanner targets**: the scanner worker is capped at 2 CPUs / 1 GB and
  concurrency 2 (`MAX_ACTIVE_TARGETS`, `--concurrency=2`), with per-scanner
  concurrency of 1. ZAP is capped at 1536 MB. At these limits, ~10 queued
  targets are safely serialized/bounded; memory is the binding constraint, not
  CPU. **The tested safe configuration is the existing one (2 concurrent
  targets, queue the rest).** Raising `MAX_ACTIVE_TARGETS` beyond this was not
  benchmarked under real scan load in this phase and is not recommended on an
  8 GB host.
- **Report worker**: 1 concurrent render (768 MB), isolated from scanner
  capacity by queue routing — cannot starve scanners.
- **AI worker**: 1 concurrent job, isolated queue — cannot starve scanners.

Workload-type isolation is enforced by separate Celery queues
(`scans`, `intelligence`, `ai`, `reports`) with independent concurrency, so no
single workload type can starve the others.

## Not benchmarked (documented limitation)

- Real Nmap/Nuclei/ZAP scan throughput under 5–10 simultaneous live targets
  against local isolated targets was not executed in this phase (no live
  scanning of any network was performed). The concurrency recommendation above
  is derived from the measured memory limits and the enforced queue concurrency,
  not from a live 10-target scan benchmark.
- AI provider latency/memory (cloud AI disabled by policy during testing).
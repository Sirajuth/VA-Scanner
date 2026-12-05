#!/usr/bin/env bash
# VA-Scanner backup (Phase 10).
#
# Produces a timestamped, checksummed backup of:
#   1. PostgreSQL logical dump (pg_dump, custom format)
#   2. Scanner artifacts volume (raw scan outputs)
#   3. Report artifacts + immutable snapshots (subtree of the same volume)
#   4. Deployment configuration EXCLUDING secrets (compose + .env.example)
#   5. Migration revision (recorded in the manifest)
#
# Redis is deliberately NOT backed up: it is a broker/cache, not the
# authoritative source of scan/report history (that lives in PostgreSQL and the
# artifact volume).
#
# Usage: scripts/backup.sh [OUTPUT_DIR]
#   OUTPUT_DIR defaults to ./backups
# Credentials are read from the running containers; none are embedded here.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

OUT_DIR="${1:-./backups}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="${OUT_DIR}/va-scanner-backup-${TS}"
mkdir -p "${BACKUP_DIR}"

log() { printf '[backup %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() { printf '[backup] ERROR: %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || die "docker not found"
docker compose ps --status running >/dev/null 2>&1 || die "compose services are not running; start them first"
docker compose ps postgres --status running >/dev/null 2>&1 || die "postgres container is not running"

log "Backup root: ${BACKUP_DIR}"

# --- Resolve a short Git commit for provenance -------------------------------
GIT_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo 'unknown')"

# --- 1. PostgreSQL logical dump ---------------------------------------------
log "Dumping PostgreSQL (custom format)..."
PG_USER="$(docker compose exec -T postgres printenv POSTGRES_USER 2>/dev/null || echo va_scanner)"
PG_DB="$(docker compose exec -T postgres printenv POSTGRES_DB 2>/dev/null || echo va_scanner)"
docker compose exec -T postgres pg_dump -U "${PG_USER}" -d "${PG_DB}" -Fc \
  --no-owner --no-privileges > "${BACKUP_DIR}/postgres.dump"
test -s "${BACKUP_DIR}/postgres.dump" || die "pg_dump produced an empty file"

# --- 2. Migration revision (authoritative schema state) ---------------------
log "Recording migration revision..."
docker compose exec -T postgres psql -U "${PG_USER}" -d "${PG_DB}" -tAc \
  "SELECT version_num FROM alembic_version;" > "${BACKUP_DIR}/alembic_revision.txt" 2>/dev/null \
  || echo "unknown" > "${BACKUP_DIR}/alembic_revision.txt"

# --- 3. Artifact volume (scanner outputs + reports/snapshots) ---------------
log "Archiving scanner artifact volume..."
VOLUME="va-scanner_scanner_artifacts"
docker run --rm -v "${VOLUME}":/data:ro -v "${PWD}/${BACKUP_DIR}":/out alpine \
  tar -czf /out/artifacts.tar.gz -C /data . 2>/dev/null
test -s "${BACKUP_DIR}/artifacts.tar.gz" || die "artifact archive is empty"

# --- 4. Configuration EXCLUDING secrets ------------------------------------
log "Copying configuration (secrets excluded)..."
mkdir -p "${BACKUP_DIR}/config"
cp docker-compose.yml "${BACKUP_DIR}/config/" 2>/dev/null || true
cp .env.example "${BACKUP_DIR}/config/" 2>/dev/null || true
cp README.md "${BACKUP_DIR}/config/" 2>/dev/null || true
# Never copy the real .env (contains secrets) into the backup.

# --- 5. Manifest with checksums ---------------------------------------------
log "Writing manifest + checksums..."
python3 - "$BACKUP_DIR" "$TS" "$GIT_COMMIT" <<'PY'
import hashlib, json, os, sys
from datetime import datetime, timezone
backup_dir, ts, commit = sys.argv[1], sys.argv[2], sys.argv[3]
rev = open(os.path.join(backup_dir, "alembic_revision.txt")).read().strip()
files = {}
for name in sorted(os.listdir(backup_dir)):
    p = os.path.join(backup_dir, name)
    if os.path.isfile(p):
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        files[name] = {"sha256": h.hexdigest(), "size": os.path.getsize(p)}
manifest = {
    "backup_timestamp_utc": ts,
    "created_at": datetime.now(timezone.utc).isoformat(),
    "git_commit": commit,
    "alembic_revision": rev,
    "postgres_dump_format": "pg_dump custom (pg_restore)",
    "includes": ["postgres", "scanner_artifacts", "report_artifacts", "config_no_secrets"],
    "excludes": ["redis (broker/cache, not authoritative)", "secrets (.env)"],
    "files": files,
}
with open(os.path.join(backup_dir, "manifest.json"), "w") as fh:
    json.dump(manifest, fh, indent=2)
print(json.dumps({"manifest": "manifest.json", "files": list(files)}))
PY

log "Backup complete: ${BACKUP_DIR}"
log "Validate with: scripts/verify_backup.sh ${BACKUP_DIR}"
#!/usr/bin/env bash
# VA-Scanner restore (Phase 10). DESTRUCTIVE — use with care.
#
# Restores PostgreSQL and the artifact volume from a verified backup. Safety:
#   - Requires an explicit confirmation flag (see CONFIRM below).
#   - Refuses to run unless the target is a disposable environment OR the
#     operator passes --confirm destructive-restore.
#   - Validates checksums BEFORE touching the database.
#   - Never deletes the original backup.
#   - Never runs docker volume prune / docker system prune.
#
# Usage:
#   scripts/restore.sh <BACKUP_DIR> --target disposable
#   scripts/restore.sh <BACKUP_DIR> --target production --confirm destructive-restore

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

log() { printf '[restore] %s\n' "$*"; }
die() { printf '[restore] ABORT: %s\n' "$*" >&2; exit 1; }

BACKUP_DIR=""
TARGET=""
CONFIRM=""

# Flag-aware parsing: positional backup dir, then --target / --confirm.
while [ $# -gt 0 ]; do
  case "$1" in
    --target)
      TARGET="${2:-}"; shift 2 ;;
    --confirm)
      CONFIRM="--confirm"; shift
      # Consume the trailing confirmation phrase (e.g. destructive-restore).
      if [ "${1:-}" = "destructive-restore" ]; then CONFIRM_PHRASE="destructive-restore"; shift; fi
      ;;
    *)
      if [ -z "${BACKUP_DIR}" ]; then BACKUP_DIR="$1"; shift; else die "Unexpected argument: $1"; fi ;;
  esac
done

[ -n "${BACKUP_DIR}" ] || die "Usage: $0 <BACKUP_DIR> --target <disposable|production> [--confirm destructive-restore]"
[ -d "${BACKUP_DIR}" ] || die "${BACKUP_DIR} is not a directory"
[ "${TARGET}" = "disposable" ] || [ "${TARGET}" = "production" ] || die "--target must be 'disposable' or 'production'"

# Safety gate: production restore requires an explicit, unambiguous confirmation.
if [ "${TARGET}" = "production" ]; then
  [ "${CONFIRM}" = "--confirm" ] && [ "${CONFIRM_PHRASE:-}" = "destructive-restore" ] \
    || die "Production restore is destructive and requires: --confirm destructive-restore"
fi

command -v docker >/dev/null 2>&1 || die "docker not found"
docker compose ps postgres --status running >/dev/null 2>&1 || die "postgres container must be running"

# Step 1 — validate checksums BEFORE mutating anything.
log "Validating backup checksums before restore..."
"${SCRIPT_DIR}/verify_backup.sh" "${BACKUP_DIR}" || die "Backup failed verification; refusing to restore"

PG_USER="$(docker compose exec -T postgres printenv POSTGRES_USER 2>/dev/null || echo va_scanner)"
PG_DB="$(docker compose exec -T postgres printenv POSTGRES_DB 2>/dev/null || echo va_scanner)"

log "Target=${TARGET} Backup=${BACKUP_DIR}"

if [ "${TARGET}" = "disposable" ]; then
  # Restore into a SEPARATE throwaway database; the live DB is untouched.
  RESTORE_DB="va_scanner_restore_$$"
  log "Creating disposable database ${RESTORE_DB}..."
  docker compose exec -T postgres psql -U "${PG_USER}" -d postgres -c \
    "CREATE DATABASE \"${RESTORE_DB}\" OWNER \"${PG_USER}\";" >/dev/null
  TARGET_DB="${RESTORE_DB}"
else
  TARGET_DB="${PG_DB}"
  log "WARNING: restoring into the PRODUCTION database ${TARGET_DB}."
fi

log "Restoring PostgreSQL into ${TARGET_DB}..."
# Stream the verified dump through the postgres container.
cat "${BACKUP_DIR}/postgres.dump" | docker compose exec -T postgres pg_restore \
  -U "${PG_USER}" -d "${TARGET_DB}" --no-owner --no-privileges --clean --if-exists \
  || die "pg_restore failed into ${TARGET_DB}"

log "Restoring artifact volume..."
VOLUME="va-scanner_scanner_artifacts"
docker run --rm -i -v "${VOLUME}":/data -v "${PWD}/${BACKUP_DIR}":/b:ro alpine \
  sh -c "tar -xzf /b/artifacts.tar.gz -C /data" \
  || die "artifact restore failed"

log "Restore complete into ${TARGET_DB}."
if [ "${TARGET}" = "disposable" ]; then
  log "Disposable DB ${TARGET_DB} left in place for inspection. Drop it manually when done:"
  log "  docker compose exec -T postgres psql -U ${PG_USER} -d postgres -c \"DROP DATABASE ${TARGET_DB};\""
fi
log "Original backup retained at ${BACKUP_DIR}."
log "Next: verify application health and artifact/snapshot checksums (docs/BACKUP_RESTORE.md)."
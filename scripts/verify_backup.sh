#!/usr/bin/env bash
# Validate a VA-Scanner backup directory (Phase 10).
#
# Checks:
#   1. manifest.json present and parseable
#   2. every file listed in the manifest exists
#   3. every file's SHA-256 matches the manifest
#   4. the PostgreSQL dump is a valid pg_dump archive (pg_restore --list)
#
# Usage: scripts/verify_backup.sh <BACKUP_DIR>

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

BACKUP_DIR="${1:-}"
[ -n "${BACKUP_DIR}" ] || { echo "Usage: $0 <BACKUP_DIR>"; exit 2; }
[ -d "${BACKUP_DIR}" ] || { echo "ERROR: ${BACKUP_DIR} is not a directory"; exit 1; }

log() { printf '[verify] %s\n' "$*"; }
die() { printf '[verify] FAIL: %s\n' "$*" >&2; exit 1; }

MANIFEST="${BACKUP_DIR}/manifest.json"
[ -f "${MANIFEST}" ] || die "manifest.json not found in ${BACKUP_DIR}"

command -v docker >/dev/null 2>&1 || die "docker not found"
docker compose ps postgres --status running >/dev/null 2>&1 || die "postgres container must be running to validate the pg_dump"

log "Validating manifest checksums in ${BACKUP_DIR}..."
FAILED=0
python3 - "$MANIFEST" <<'PY'
import hashlib, json, os, sys
manifest_path = sys.argv[1]
base = os.path.dirname(manifest_path)
manifest = json.load(open(manifest_path))
files = manifest.get("files", {})
if not files:
    print("ERROR: manifest lists no files"); sys.exit(1)
bad = 0
for name, meta in files.items():
    p = os.path.join(base, name)
    if not os.path.isfile(p):
        print(f"MISSING: {name}"); bad += 1; continue
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != meta.get("sha256"):
        print(f"CHECKSUM MISMATCH: {name}"); bad += 1
print(f"checked {len(files)} file(s)")
sys.exit(1 if bad else 0)
PY
[ $? -eq 0 ] || die "checksum validation failed"

# Validate the pg_dump archive is readable.
PG_USER="$(docker compose exec -T postgres printenv POSTGRES_USER 2>/dev/null || echo va_scanner)"
log "Validating pg_dump archive..."
docker run --rm -i -v "${PWD}/${BACKUP_DIR}":/b:ro postgres:15-alpine \
  pg_restore --list /b/postgres.dump >/dev/null 2>&1 \
  || die "postgres.dump is not a valid pg_dump archive"

log "OK: backup is internally consistent and the pg_dump is valid."
log "Note: this validates structure/checksums only. A full restore drill is required"
log "      to prove recoverability (see docs/BACKUP_RESTORE.md)."
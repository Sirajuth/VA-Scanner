# Backup & Restore

Executable procedures for protecting and recovering the platform. Implemented by
`scripts/backup.sh`, `scripts/verify_backup.sh`, and `scripts/restore.sh`.

## What is backed up

1. **PostgreSQL** — logical dump (`pg_dump` custom format). This is the
   authoritative source for campaigns, targets, findings, scan/report history,
   users, AI config, and the migration revision.
2. **Scanner artifacts** — the `va-scanner_scanner_artifacts` volume (raw scan
   outputs).
3. **Report artifacts + immutable snapshots** — a subtree of the same volume
   (`reports/<report_id>/...`).
4. **Configuration (no secrets)** — `docker-compose.yml`, `.env.example`,
   `README.md`. The real `.env` (secrets) is deliberately **excluded**.
5. **Migration revision** — `alembic_version` recorded in `manifest.json`.

**Redis is intentionally not backed up.** It is a Celery broker/cache, not the
authoritative store of scan/report history. On restore it is treated as
disposable.

## Backup

```bash
scripts/backup.sh [OUTPUT_DIR]      # default OUTPUT_DIR: ./backups
```

Produces `OUTPUT_DIR/va-scanner-backup-<UTC timestamp>/` containing:
`postgres.dump`, `artifacts.tar.gz`, `alembic_revision.txt`, `config/`,
and `manifest.json` with SHA-256 checksums, the Git commit, and the migration
revision.

Requirements: the `postgres` container must be running. Credentials are read
from the running containers; none are embedded in the scripts. The `backups/`
directory is git-ignored.

## Verify a backup

```bash
scripts/verify_backup.sh backups/va-scanner-backup-<TS>
```

Validates: manifest parseable, every listed file present, every SHA-256 matches,
and `postgres.dump` is a valid `pg_dump` archive. This proves structural
integrity but **not** recoverability.

## Restore

```bash
# Preferred: restore into a separate throwaway database for inspection.
scripts/restore.sh backups/va-scanner-backup-<TS> --target disposable

# Destructive production restore (explicit confirmation required):
scripts/restore.sh backups/va-scanner-backup-<TS> --target production --confirm destructive-restore
```

Safety properties:

- Checksums are validated **before** any mutation.
- `--target disposable` creates a separate `va_scanner_restore_<pid>` database;
  the live database is untouched.
- Production restore requires the unambiguous `--confirm destructive-restore`
  phrase.
- The original backup is never deleted. The scripts never run
  `docker volume prune` / `docker system prune`.

After restore, drop the disposable database when finished (the script prints the
exact command).

## Restore drill (executed in Phase 10)

A real drill was performed against the live environment:

1. `scripts/backup.sh` produced `va-scanner-backup-20261205T065710Z`
   (postgres.dump 9.6 MB, artifacts 293 KB, migration `0010_phase10_auth_rbac`).
2. `scripts/verify_backup.sh` — 3 files checked, checksums OK, pg_dump valid.
3. `scripts/restore.sh --target disposable` restored into
   `va_scanner_restore_111263`.
4. Post-restore verification: **32 tables** present; row counts matched the live
   system (campaigns=8, targets=26, findings=90, users=0,
   `alembic_version=0010_phase10_auth_rbac`).
5. Disposable database dropped afterwards.

This proves the backup is recoverable and migration-consistent. Note: this drill
restored the database and artifact volume; it did not re-point a running app at
the restored data (that requires the volume-restore path, exercised by the same
`artifacts.tar.gz` extraction).

## Disaster recovery notes

- Restore order: provision infra → restore artifacts volume → restore PostgreSQL
  → run `alembic upgrade head` (no-op if revision matches) → start services →
  verify health + checksums.
- Report artifact references are checksummed in the database; after restore,
  spot-check that `reports.snapshot_checksum` still matches
  `reports/reports/<id>/snapshot.json`.
- **Recovery from `SECRET_KEY` rotation:** JWTs signed with the old key become
  invalid; users simply log in again. No data loss.
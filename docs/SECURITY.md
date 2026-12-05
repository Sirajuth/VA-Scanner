# Security Model & Configuration

This document describes the actual security boundaries implemented in the
platform, how to configure them for production, and their known limitations.

For the full audit (findings, evidence, severities) see
[SECURITY_AUDIT_PHASE10.md](SECURITY_AUDIT_PHASE10.md).

## 1. Authentication & authorization boundary

The platform implements **JWT bearer authentication with role-based access
control**. Behavior is selected by `AUTH_ENABLED`:

- `AUTH_ENABLED=true` (**required for production**): all data endpoints require
  a valid bearer token. Missing/invalid tokens return `401`; insufficient role
  returns `403`.
- `AUTH_ENABLED=false`: the pre-hardening open-access behavior is preserved.
  This is intended **only** for local development and the automated test suite.
  **Never enable this on an exposed deployment.**

### Roles

| Role | Read | Modify campaigns/scans/findings/intel | AI/MCP & user administration |
|---|---|---|---|
| `viewer` | yes | no | no |
| `operator` | yes | yes | no |
| `admin` | yes | yes | yes |

Enforcement is server-side and fails closed:

- Reads require `viewer`.
- Mutations (POST/PUT/PATCH/DELETE) on operational resources require
  `operator` (`require_write`).
- AI configuration, MCP configuration, and user management require `admin`.
- The database `users.role` value is authoritative and re-checked on every
  request, so role changes take effect immediately (no waiting for token
  expiry).

### Token handling

- Access tokens are short-lived signed JWTs (HS256, `SECRET_KEY`), default 60
  minutes (`AUTH_ACCESS_TOKEN_EXPIRE_MINUTES`).
- Tokens are **bearer tokens held in client memory**. The frontend MUST NOT
  store them in `localStorage`. Use an in-memory variable or a secure, httpOnly
  cookie if a cookie-based session is preferred.
- Logout is stateless (the client discards the token). Server-side revocation
  is achieved by deactivating the account (`is_active=false`), which is checked
  on every request.

### Administrator bootstrap

There are **no hardcoded credentials**. On startup, when `AUTH_ENABLED=true` and
no administrator exists, `bootstrap_admin` creates one:

- Email: `AUTH_BOOTSTRAP_ADMIN_EMAIL` (default `admin@va-scanner.local`).
- Password: `AUTH_BOOTSTRAP_ADMIN_PASSWORD` if set; otherwise a strong random
  password is generated and written **once** to the backend log
  (`BOOTSTRAP ADMIN created: ... password=...`). Retrieve it from
  `docker compose logs backend` immediately and store it securely - it is never
  shown again and never returned by any API.

Bootstrap is idempotent and never overwrites an existing administrator.

### Login protection

Failed logins are rate limited (sliding window + lockout):
`AUTH_LOGIN_MAX_ATTEMPTS` failures within `AUTH_LOGIN_WINDOW_SECONDS` lock the
identity+IP for `AUTH_LOGIN_LOCKOUT_SECONDS`. The lockout fails closed.
Invalid-credential responses are generic (they do not reveal whether an account
exists).

## 2. Passwords and secrets

- Passwords are hashed with **bcrypt** (72-byte inputs are SHA-256 pre-hashed to
  avoid truncation). Plaintext passwords are never stored or logged.
- Password hashes are never returned by any endpoint.
- All secrets come from environment variables (`.env`, git-ignored). `.env.example`
  contains placeholders only.
- Before deploying, generate strong values:

  ```bash
  python -c "import secrets; print(secrets.token_urlsafe(32))"   # SECRET_KEY
  python -c "import secrets; print(secrets.token_urlsafe(32))"   # ZAP_API_KEY
  python -c "import secrets; print(secrets.token_urlsafe(32))"   # AI_ADMIN_TOKEN
  python -c "import secrets; print(secrets.token_urlsafe(32))"   # AI_SECRET_KEY
  ```

- The frontend bundle must never contain secrets; only `NEXT_PUBLIC_*` values
  (e.g. the API URL) are exposed to the browser.

## 3. Network exposure

- **Do not publish PostgreSQL or Redis ports to the host in production.** Remove
  the `ports:` sections for `postgres` and `redis` from `docker-compose.yml`
  (or override them). Redis runs without a password by design; PostgreSQL uses
  a configurable password - keep both internal-only on the `va_network` bridge.
- Only the `backend` and `frontend` ports should be reachable (behind a reverse
  proxy / TLS termination in production).
- ZAP is **not** host-published; it is reached only over the internal Docker
  network by the scanner worker, and additionally protected by `ZAP_API_KEY`
  plus an internal address allowlist.
- Set `ENVIRONMENT=production` and `DEBUG=false` in production. This disables
  the interactive API docs (`/docs`, `/redoc`, `/openapi.json`) and debug mode.

## 4. Scanner authorization & SSRF

- Target validation enforces scope limits (max CIDR hosts, private/link-local
  controls) before any scan.
- Nmap/Nuclei/ZAP are executed with `shell=False` and argv allowlists with `--`
  end-of-options guards; ZAP profile configs explicitly reject
  `args/argv/command/shell/cmd/zap_api` keys.
- Active web scanning requires an explicit authorization acknowledgment
  (`authorization_acknowledged` / `active_scan_confirmed`).
- ZAP OpenAPI import treats the supplied document URL as an SSRF vector and
  validates it server-side with an allowlist.
- **Only scan targets you are explicitly authorized to assess.**

## 5. AI & MCP privacy

- AI is **disabled by default** (`AI_MODE=disabled`).
- Cloud AI requires **both** `AI_CLOUD_ENABLED=true` **and** an explicit
  administrator approval stored in the DB. Configuring an API key is NOT
  approval.
- There is **no automatic local-to-cloud fallback**. Local failures never
  escalate to a cloud provider.
- Every field sent to a cloud provider is classified server-side
  (`ai_classification.py`): credentials, secrets, tokens, session material,
  personal data, and raw scanner artifacts are **blocked by default**; restricted
  categories are redacted or block the request per the configured policy. The
  classification fails closed.
- MCP exposes a **read-only tool allowlist** - no arbitrary SQL, shell,
  filesystem, or unrestricted HTTP tools; active scan initiation/cancellation is
  not exposed through MCP. All MCP calls are authorized and audited.
- AI/MCP mutations require the authenticated `admin` role (in addition to the
  legacy `X-AI-Admin-Token`).

## 6. Reporting & artifacts

- Report artifacts and immutable snapshots live under an internal storage root
  (`ARTIFACT_DIR/reports/<report_id>/`). Internal filesystem paths are never
  returned by any API.
- Downloads go through controlled endpoints that verify the artifact exists,
  return `Content-Disposition` + `X-Artifact-Sha256`, and prevent cross-report
  access and path traversal.
- Snapshot integrity is checksummed (SHA-256); completed reports are immutable.
- CSV/XLSX exports neutralize spreadsheet formula injection (cells beginning
  with `= + - @`).
- Downloading reports requires authentication (viewer+) in production.

## 7. HTTP hardening

Every response includes `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive
`Content-Security-Policy`, and `Permissions-Policy`. CORS is restricted to
`CORS_ORIGINS`.

## 8. Recommended production hardening checklist

1. `ENVIRONMENT=production`, `DEBUG=false`, `AUTH_ENABLED=true`.
2. Generate and set `SECRET_KEY`, `ZAP_API_KEY`, `AI_ADMIN_TOKEN`,
   `AI_SECRET_KEY`, strong `POSTGRES_PASSWORD`.
3. Remove `postgres`/`redis` host port publications.
4. Use a production backend command (no `--reload`) and a production frontend
   build.
5. Terminate TLS in a reverse proxy in front of backend/frontend.
6. Retrieve the bootstrap admin password from the backend log, then log in and
   change it (`POST /api/v1/auth/change-password`).
7. Create operator/viewer accounts as needed; do not share the admin account.
8. Schedule `scripts/backup.sh` and periodically `docker builder prune`.
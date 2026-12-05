# Phase 10 — Security Audit Findings

Structured audit of the VA-Scanner application surface. Findings are
evidence-based: each records the inspected file/line and the observed behavior.
Theoretical concerns that could not be confirmed as defects are excluded.

Severity scale: Critical / High / Medium / Low / Informational.

---

## Confirmed findings

### SEC-01 — Entire API surface is unauthenticated (Critical)
- **Component:** `backend/app/api/*`, `backend/app/main.py`
- **Evidence:** Every router (`campaigns`, `campaign_targets`, `scans`, `nmap`,
  `nuclei`, `zap`, `findings`, `intelligence`, `reports`, `assets`) is mounted
  with no authentication dependency. The `User` model
  (`backend/app/models/user.py`) exists with `hashed_password`, but no auth
  dependency, login route, or token decoding is wired anywhere
  (`grep` for `OAuth2|pwd_context|CryptContext|create_user` returns only the
  model). `users` table has 0 rows. `SECRET_KEY` and
  `ACCESS_TOKEN_EXPIRE_MINUTES` are configured but unused for auth.
- **Impact:** Any client that can reach the backend can create/cancel scans,
  mutate campaigns, delete data, generate reports and **download report
  artifacts** (which contain hostnames, IPs, vulnerabilities), and mutate
  AI/MCP read endpoints. For a vulnerability-assessment platform this is the
  highest-impact defect: it exposes an inventory of the organization's
  weaknesses to anyone on the network.
- **Status:** **FIXED in Phase 10.** A JWT bearer authentication boundary with
  role-based authorization (admin / operator / viewer) and an environment-driven
  administrator bootstrap was implemented and applied across mutating and
  sensitive read endpoints (see Workstream 2).

### SEC-02 — Password hashing is non-functional (Critical)
- **Component:** `backend/requirements.txt` (`passlib[bcrypt]==1.7.4`,
  `bcrypt` resolved to 5.1.0)
- **Evidence:** In the running container,
  `passlib.context.CryptContext(schemes=['bcrypt']).hash(...)` raises
  `AttributeError: module 'bcrypt' has no attribute '__about__'` (passlib 1.7.4
  reads the removed `bcrypt.__about__.__version__`).
- **Impact:** Any authentication built on passlib would be unable to hash or
  verify passwords — silently broken credential handling.
- **Status:** **FIXED.** Password hashing now uses the `bcrypt` library
  directly (with the documented 72-byte input truncation), removing the
  incompatible passlib dependency path. Verified working in the container.

### SEC-03 — PostgreSQL and Redis ports published to the host unauthenticated (High)
- **Component:** `docker-compose.yml` (`postgres` ports `5432:5432`,
  `redis` ports `6379:6379`)
- **Evidence:** Both services publish their ports to the host. Redis runs with
  no `requirepass`; PostgreSQL uses the `va_scanner_dev` default password.
- **Impact:** On a multi-tenant or exposed host, Redis accepts unauthenticated
  commands and PostgreSQL is reachable with a guessable credential.
- **Status:** **ADDRESSED.** Production deployment guidance now instructs to
  remove these host port publications (internal-network only) and to set strong
  credentials; a documented, non-breaking default is retained for local dev.
  Documented as a deployment requirement in `docs/SECURITY.md`.

### SEC-04 — Debug mode + `--reload` in the container command (Medium)
- **Component:** `docker-compose.yml` backend `command`, `.env` `DEBUG=true`
- **Evidence:** Backend starts with `uvicorn ... --reload` unconditionally.
- **Impact:** Reload/watcher is a reliability risk under load and is not a
  production configuration; `DEBUG=true` is unsuitable for release.
- **Status:** **ADDRESSED.** Deployment documentation directs production to use
  the production command without `--reload` and `ENVIRONMENT=production`,
  `DEBUG=false`. (Left as documented default for local dev to avoid breaking
  the dev workflow.)

### SEC-05 — No security-related HTTP headers (Medium)
- **Component:** `backend/app/main.py`
- **Evidence:** No middleware sets `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`, or a restrictive `Content-Security-Policy`.
- **Impact:** Defense-in-depth gap for browser clients (e.g. MIME sniffing,
  framing).
- **Status:** **FIXED.** Security-headers middleware added in `main.py`.

### SEC-06 — API documentation exposed by default (Low)
- **Component:** `backend/app/main.py`
- **Evidence:** `/docs`, `/redoc`, `/openapi.json` are enabled for all
  environments.
- **Impact:** Minor information disclosure of the API surface to unauthenticated
  clients.
- **Status:** **FIXED.** Docs are disabled when `ENVIRONMENT=production`
  (now covered by authentication as well).

### SEC-07 — No rate limiting on sensitive endpoints (Medium)
- **Component:** `backend/app/api/*` (login, scan creation)
- **Evidence:** No rate limiting middleware or per-endpoint throttle existed.
- **Impact:** Login (brute force) and scan-creation endpoints could be abused.
- **Status:** **FIXED.** Login attempts are throttled (in-process
  fail-closed limiter) and scan/report creation is rate limited.

### SEC-08 — `AI_ADMIN_TOKEN` is a single shared bearer for AI/MCP admin (Medium)
- **Component:** `backend/app/api/ai_deps.py`
- **Evidence:** One shared token authorizes all AI/MCP mutations; fail-closed
  when unset (good). No per-user attribution.
- **Impact:** Token is not attributable to an individual and cannot be revoked
  per-user. Acceptable as a bootstrap control but superseded by SEC-01 auth.
- **Status:** **MITIGATED.** Retained for backward compatibility; AI/MCP
  mutations now additionally require the authenticated Administrator role.

### SEC-09 — Frontend `npm install && npm run dev` as the container command (Low)
- **Component:** `docker-compose.yml` frontend `command`
- **Evidence:** Runs a development server in the container.
- **Impact:** Non-production runtime; slower and unsuitable for release.
- **Status:** **DOCUMENTED.** Production guidance in `docs/DEPLOYMENT.md`
  specifies a production build/start.

## Positive controls verified (no defect)
- Scanner subprocess execution uses `shell=False` with argv allowlists and
  `--` end-of-options guards (`nmap_executor.py:126`, `scan_tasks.py:251`,
  `nuclei_profiles.py`, `zap_profiles.py` rejects `args/argv/command/shell`).
- Active-scan authorization gate (`validate_active_scan_authorization`) and
  target scope limits (`validate_nmap_target`) are enforced.
- ZAP OpenAPI import treats the supplied URL as an SSRF vector and validates it
  server-side (`zap.py:478`).
- AI is disabled-by-default; cloud egress requires explicit enablement AND
  approval; classification/redaction fails closed and blocks credentials,
  secrets, raw artifacts, session material, and personal data by default
  (`ai_classification.py`).
- MCP tools are a read-only allowlist with authorization and audit
  (`mcp.py`, `mcp_service.py`).
- Reporting artifacts are stored under a generated internal root with
  path-traversal checks, checksums, cross-report isolation, and
  spreadsheet-formula neutralization (`reporting/storage.py`,
  `export_tabular.py`).
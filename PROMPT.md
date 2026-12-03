# VULNERABILITY ASSESSMENT PLATFORM
## Master Build Instructions — PROMPT.md
# IMPORTANT — CURRENT PROJECT STATE AND EXECUTION ENVIRONMENT

These instructions override conflicting environment assumptions or implementation instructions elsewhere in this document.

## Environment

- Host OS: Windows 10.
- Linux environment: WSL2 Ubuntu.
- Project directory on Windows: `D:\MY FOLDER\PROJECT\VA-Scanner`.
- Equivalent WSL2 path: `/mnt/d/MY FOLDER/PROJECT/VA-Scanner`.
- All Docker, Docker Compose, migration, build, and test commands must execute inside WSL2 Ubuntu Bash.
- Never assume the project is located at `D:\01. MY FOLDER\PROJECT\VA-Scanner`.
- Do not create or use a duplicate project directory.

## Current Project State

Phases 1–7 have been implemented. Do not recreate completed phases or overwrite existing implementation unnecessarily.

### Phase 7 — Vulnerability Intelligence & Knowledge Base (COMPLETE)

Implemented and verified:
- **Database (migration `0006_phase7_intelligence`)**: `cve_intelligence`, `cwe_catalog`, `affected_products`, `epss_history`, `kev_intelligence`, `intelligence_sync_history`, `finding_enrichment`. Existing Phase 1-6 tables and rows are untouched.
- **Provider adapters** (`app/services/intelligence_providers.py`): NVD CVE API 2.0 (pagination, incremental sync by modification date, bounded retries, rate limiting, optional `NVD_API_KEY`), CISA KEV catalog, FIRST EPSS (0-1 probability validation). Strict CVE-ID validation and server-side URL allowlist.
- **Version matching engine** (`app/services/version_matching.py`): ecosystem-aware comparison (SemVer, PEP 440, Debian, RPM), CPE matching, inclusive/exclusive boundaries, and conservative assessment statuses (`confirmed_affected`, `potentially_affected`, `not_affected`, `unknown`, `needs_review`). Missing version never yields a confirmed match.
- **Services**: synchronization + checkpointing + overlapping-sync guard, finding enrichment (never mutates original scanner evidence), and conservative cross-scanner correlation (CVE + asset identity only).
- **Celery tasks** (`app/workers/intelligence_tasks.py`): NVD/KEV/EPSS sync on a beat schedule, running on the existing worker (no second queue/scheduler added).
- **API** (`app/api/intelligence.py`, `/api/v1/intelligence/...`): provider status, CVE search/detail, EPSS (current + history), KEV list/search, product search, product/version assessment, finding enrichment, and sync trigger/history.
- **Frontend** Knowledge Base: overview with provider status, CVE Explorer with filters, CVE detail (CVSS/CWE/EPSS/KEV/references/remediation), and Synchronization Management with history and duplicate-click protection.

Live provider verification performed against real NVD, CISA KEV, and FIRST EPSS endpoints (bounded samples).

The immediate task is to inspect the existing implementation, diagnose outstanding issues, verify Phase 1, and proceed to Phase 2 only after Phase 1 is verified.

If WSL2 execution is unavailable, stop and report the limitation. Do not claim successful execution or testing.

**Project Type:** Self-Hosted Vulnerability Assessment Platform  
**Architecture:** Modular Monolith + Asynchronous Scanner Workers  
**Development Approach:** Incremental, production-minded, resource-aware  
**Primary Environment:** Windows + WSL2 + Docker Desktop  
**Target Machine:** 8 CPU cores, 8 GB RAM, no GPU

---

# 1. ROLE AND OBJECTIVE

Act as a Senior Software Architect, Backend Engineer, Frontend Engineer, DevSecOps Engineer, and Application Security Engineer.

Your task is to design and implement a functional, self-hosted Vulnerability Assessment Platform (VAP), inspired by the workflow and usability of professional vulnerability assessment tools such as Nessus.

Do not build a static UI prototype. Build a working application with real backend functionality, persistent data, scanner integrations, background execution, and vulnerability reporting.

Work incrementally. Implement the project in clearly defined phases. Each phase must produce working, testable code before proceeding to the next phase.

Do not skip implementation details, replace functionality with mock data, or claim that an integration works when it has not been tested.

# 2. PROJECT OBJECTIVES

The platform must support:

1. Host and network vulnerability assessment.
2. Web application vulnerability assessment.
3. Multiple targets within a single assessment campaign.
4. Asynchronous scanning that continues when users navigate away from the page.
5. Centralized scan queue and execution monitoring.
6. Vulnerability normalization and severity classification.
7. Vulnerability intelligence enrichment.
8. Product/version-based patch and remediation guidance.
9. AI-assisted vulnerability analysis through configurable cloud providers.
10. Exportable assessment reports.

The platform is intended for authorized security assessments only.

# 3. HARDWARE AND RESOURCE CONSTRAINTS

The initial deployment environment is:

- CPU: 8 cores
- RAM: 8 GB
- GPU: None
- Operating System: Windows with WSL2
- Deployment: Single server
- Container Runtime: Docker Desktop using WSL2 backend

Resource constraints are mandatory architectural considerations.

Initial execution policy:

- Minimum campaign capacity: 10 targets.
- Initial global active-target concurrency: 2.
- Allow configurable concurrency after resource benchmarking.
- Nmap worker concurrency: 1.
- Nuclei worker concurrency: 1.
- OWASP ZAP: on-demand, initially one instance.
- OpenVAS: disabled by default.
- AI inference: cloud-based.
- Do not require local GPU or local LLM inference.

A campaign may contain 10 or more targets, but this does not mean all targets must execute simultaneously.

Implement queueing, resource-aware scheduling, and backpressure.

Do not launch additional resource-intensive jobs when system resources are insufficient.

# 4. TECHNOLOGY STACK

Use the following technologies unless a technical limitation requires a documented alternative.

## Frontend

- Next.js
- TypeScript
- Tailwind CSS
- A reusable component architecture
- Responsive dashboard interface

## Backend

- Python
- FastAPI
- SQLAlchemy
- Pydantic
- Alembic for database migrations

## Database and Queue

- PostgreSQL
- Redis
- Celery

## Scanner Integrations

- Nmap + NSE Scripts: Host and Network assessment.
- Nuclei: Web and infrastructure vulnerability detection.
- OWASP ZAP: Web application security testing.
- testssl.sh: TLS/SSL configuration assessment.
- Greenbone Community Edition: Optional external scanner integration.

Scanner integrations must use independent adapters. Do not tightly couple scanner-specific code to the core assessment logic.

## AI and MCP

- Internal MCP server.
- Configurable cloud AI providers.
- Provider adapter architecture.
- AI must be optional.

## Deployment

- Docker
- Docker Compose
- WSL2

# 5. SYSTEM ARCHITECTURE

Implement a modular monolith with isolated asynchronous scanner workers.

The main components are:

1. Frontend application.
2. FastAPI backend.
3. PostgreSQL database.
4. Redis message broker.
5. Celery orchestration worker.
6. Nmap worker.
7. Nuclei worker.
8. ZAP worker.
9. Reporting worker.
10. Internal MCP server.
11. Optional AI integration layer.

The backend must be the central authority for assessment state, scheduling, results, and cancellation.

The frontend must never be responsible for keeping a scan alive.

Persist scan states and events in PostgreSQL. Redis must not be the only source of truth for scan progress.

# 6. CORE DATA MODEL

Design normalized database models for at least the following entities:

- User
- Asset
- AssessmentCampaign
- CampaignTarget
- ScanJob
- ScanEvent
- ScannerIntegration
- ScannerProfile
- Finding
- FindingEvidence
- VulnerabilityReference
- VulnerabilityIntelligence
- KnowledgeBase
- PatchGuidance
- AIProvider
- AIAnalysisCache
- Report
- AuditLog

Use UUID primary keys where appropriate.

Every campaign must have multiple child targets.

Every target scan must be associated with its parent campaign.

Store timestamps for campaign creation, target execution, completion, and cancellation.

Store scanner metadata, raw output references, normalized findings, and execution errors.

Large scanner outputs should be stored as persistent files. Store their paths, checksums, file sizes, and metadata in PostgreSQL rather than inserting large raw files directly into database records.

# 7. ASSESSMENT CAMPAIGN AND TARGET MANAGEMENT

Implement the following workflow:

1. User creates an assessment campaign.
2. User selects assessment type:
   - Host/Network
   - Web Application
   - Combined
3. User adds one or more targets.
4. User selects scanner profiles.
5. Backend validates targets and scan configurations.
6. Campaign enters the queue.
7. Orchestrator schedules target scans based on resource availability.
8. Scanner workers execute jobs.
9. Findings are normalized and persisted.
10. Campaign status is updated.
11. User can inspect findings and generate reports.

A campaign can contain at least 10 targets.

Target scan titles and campaign creation timestamps must inherit their parent campaign context, while execution timestamps remain specific to each target.

# 8. SCANNER ADAPTER ARCHITECTURE

Every scanner must implement a consistent adapter interface.

Required methods:

- validate_config()
- health_check()
- start_scan()
- get_status()
- get_results()
- cancel_scan()
- normalize_results()

Scanner-specific execution logic must remain isolated.

## Nmap

Use Nmap and selected NSE scripts for host/network discovery and assessment.

Implement predefined profiles, such as:

- Discovery
- Basic Assessment
- Service Enumeration
- Vulnerability Assessment

Do not indiscriminately execute every NSE script.

Use safe, controlled script categories and explicit execution policies.

Support TCP connect scanning as a fallback when raw packet scanning is unavailable in the deployment environment.

Do not use privileged containers by default.

## Nuclei

Integrate Nuclei through its CLI or another maintainable supported interface.

Support:

- Template-based scanning.
- Severity filtering.
- Rate limits.
- Concurrency limits.
- Scan timeout.
- Template version tracking.
- Raw JSONL output.
- Cancellation.

Do not automatically execute unsafe or destructive templates.

## OWASP ZAP

Integrate ZAP through its supported API and Automation Framework.

Support:

- Target registration.
- Spidering.
- Passive scanning.
- Controlled active scanning.
- Scan progress.
- Alert retrieval.
- Cancellation.

Active scanning must be explicitly selected by the user.

## Greenbone Community Edition

Greenbone is optional.

The platform must function without Greenbone.

If enabled, integrate with the external Greenbone Community Edition deployment through supported interfaces such as GMP/OSP.

Do not use Greenbone BASIC as a dependency.

Do not directly access Greenbone's internal database.

# 9. SCAN QUEUE AND BACKGROUND EXECUTION

Implement a persistent asynchronous scan queue.

Required capabilities:

- Multiple campaigns in the queue.
- Multiple targets per campaign.
- Global concurrency control.
- Per-scanner concurrency control.
- Queue priority.
- Job retry policies.
- Execution timeout.
- Cancellation.
- Worker health monitoring.
- Persisted execution events.

Initial configuration:

MAX_ACTIVE_TARGETS=2
NMAP_WORKER_CONCURRENCY=1
NUCLEI_WORKER_CONCURRENCY=1
ZAP_WORKER_CONCURRENCY=1

These values must be configurable through environment variables.

A cancelled target must not automatically cancel unrelated targets.

A campaign cancellation must request cancellation for all its active and queued targets.

Preserve partial results and evidence when a scan is cancelled.

Implement graceful cancellation and cleanup of scanner processes.

The system must not lose scan state when the frontend is refreshed or closed.

# 10. VULNERABILITY NORMALIZATION

Normalize findings from all scanners into a common schema.

Required finding fields:

- Title
- Description
- Severity
- CVE
- CWE
- CVSS score
- Affected asset
- Affected service
- Port
- Protocol
- URL
- Parameter
- Detection source
- Evidence
- Reproduction instructions
- Remediation
- References
- First detected
- Last detected
- Verification status

Severity levels:

- Critical
- High
- Medium
- Low
- Informational

Do not invent missing CVE identifiers, CVSS scores, evidence, or references.

Use null or an explicit unknown value when information is unavailable.

Distinguish scanner-confirmed evidence from AI-generated suggestions.

# 11. VULNERABILITY INTELLIGENCE AND PATCH KNOWLEDGE BASE

Implement a knowledge base that works independently of AI.

Its purpose is to map detected products and versions to vulnerability information and remediation guidance.

Required capabilities:

- Product identification.
- Version identification.
- Affected version ranges.
- CVE mapping.
- CWE mapping.
- CVSS information.
- Fixed version information.
- Official vendor advisory references.
- Patch guidance.
- Mitigation guidance.
- Verification instructions.
- Confidence level.
- Last updated timestamp.

Account for distribution-specific package versions and vendor backported patches.

Never classify a product as vulnerable solely because its version string appears within a generic affected-version range.

Store the source of each intelligence record.

Prefer trusted sources such as:

- NVD
- CISA KEV
- OSV
- Official vendor advisories
- Official security bulletins

# 12. AI ANALYSIS AND MCP

AI is an optional analysis layer.

Implement a provider-independent architecture.

Potential providers:

- OpenRouter
- Groq
- Cloudflare Workers AI
- Other compatible providers in the future

Do not assume that MCP is an LLM provider.

Implement an internal MCP server that exposes controlled tools to connected AI models.

Initial MCP tools:

- lookup_cve
- lookup_cwe
- lookup_product_version
- lookup_patch_guidance
- get_asset_details
- get_findings
- get_vulnerability_references
- get_scan_summary

AI capabilities:

- Explain technical findings in understandable language.
- Summarize campaign results.
- Correlate related vulnerabilities.
- Explain potential impact.
- Recommend remediation priorities.
- Generate remediation plans.
- Produce executive summaries.

AI restrictions:

- Never fabricate vulnerability identifiers.
- Never invent affected version ranges.
- Never invent scanner evidence.
- Never claim an unverified vulnerability is confirmed.
- Clearly label AI-generated reproduction suggestions.
- Preserve source references.
- Cache repeated analysis.
- Allow AI to be disabled completely.

Scanner execution, finding normalization, severity classification, and basic remediation lookup must work without AI.

# 13. FRONTEND MODULES

Build a professional, clean, technical dashboard.

The main navigation must include:

1. Dashboard
2. Assessment Campaigns
3. Scan Queue
4. Vulnerabilities
5. Assets
6. Knowledge Base
7. Reports
8. Integrations
9. Settings

## Dashboard

Display:

- Total assets.
- Total campaigns.
- Active scans.
- Queued targets.
- Vulnerability distribution.
- Recent findings.
- Scanner health.
- System resource usage.

## Assessment Campaigns

Display:

- Campaign name.
- Assessment type.
- Target count.
- Campaign status.
- Creation time.
- Completion time.
- Severity summary.

Allow users to create, inspect, cancel, and delete campaigns according to safe lifecycle rules.

## Scan Queue

Provide a centralized queue with:

- Active campaigns.
- Active target scans.
- Queued targets.
- Completed scans.
- Failed scans.
- Cancelled scans.

Group target executions into:

- Web Application
- Host/Network

Provide campaign-level and target-level monitoring views.

## Vulnerabilities

Display normalized findings with:

- Severity filters.
- Asset filters.
- Scanner filters.
- CVE/CWE filters.
- Verification status.
- Finding details.
- Evidence.
- Remediation guidance.

## Knowledge Base

Provide searchable vulnerability and remediation intelligence.

## Reports

Support:

- PDF
- HTML
- JSON
- CSV

Reports must include scope, methodology, timestamps, findings, severity summaries, evidence, and remediation recommendations.

## Integrations

Allow users to configure and test scanner and AI provider integrations.

Optional integrations must be independently connectable and disconnectable.

# 14. SYSTEM RESOURCE MANAGEMENT

Implement resource-aware job scheduling.

Monitor:

- CPU utilization.
- RAM usage.
- Disk availability.
- Active worker count.
- Queued job count.
- Scanner process health.

Use configurable thresholds to prevent resource exhaustion.

Do not start new heavy jobs when available memory is critically low.

Do not silently discard scan results when resource limits are reached.

Use graceful backpressure rather than uncontrolled process termination.

# 15. SECURITY REQUIREMENTS

The platform itself must be designed securely.

Implement:

- Input validation.
- Authentication-ready architecture.
- Authorization checks.
- Secrets through environment variables.
- Audit logging.
- Safe process execution.
- Strict target validation.
- Command argument separation; do not build shell commands through unsafe string concatenation.
- Scanner execution timeouts.
- Output size limits.
- File storage isolation.
- API rate limiting where appropriate.
- SSRF protections.
- Protection against arbitrary filesystem access.
- Restricted container privileges.

Do not expose scanner management APIs or secrets to the frontend.

# 16. DEVELOPMENT RULES

Follow these rules throughout implementation:

1. Inspect the existing repository before creating or modifying files.
2. Do not overwrite existing working code without understanding it.
3. Maintain a clear project directory structure.
4. Separate configuration, business logic, scanner adapters, database models, and API routes.
5. Use type hints and meaningful names.
6. Add input validation and error handling.
7. Add automated tests for critical functionality.
8. Use database migrations.
9. Provide `.env.example`.
10. Provide Docker Compose configuration.
11. Provide clear README installation instructions.
12. Document every external dependency.
13. Do not hardcode credentials.
14. Do not use fake scanner results in production functionality.
15. If an external integration cannot be tested, clearly state what remains unverified.
16. Do not implement all phases in one enormous code generation step.
17. At the end of each phase, report created files, implemented functionality, tests, known limitations, and the exact next step.

# 17. IMPLEMENTATION ROADMAP

Implement the platform in the following order.

## Phase 1 — Foundation

- Repository structure.
- Docker Compose core.
- PostgreSQL.
- Redis.
- FastAPI foundation.
- Next.js foundation.
- SQLAlchemy configuration.
- Alembic.
- Health-check endpoints.
- Environment configuration.
- Initial database models.
- Basic dashboard shell.

Deliverable: application starts successfully through Docker Compose.

## Phase 2 — Campaign and Target Management

- Asset CRUD.
- Campaign CRUD.
- Campaign target management.
- Target validation.
- Campaign detail pages.
- Database persistence.

Deliverable: users can create campaigns with multiple targets.

## Phase 3 — Queue and Orchestration

- Celery.
- Redis broker.
- Persistent scan jobs.
- Global concurrency limits.
- Worker management.
- Scan event persistence.
- Cancellation.
- Queue monitoring.

Deliverable: working asynchronous job lifecycle.

## Phase 4 — Nmap Integration

- Nmap adapter.
- NSE profiles.
- Host discovery.
- Service enumeration.
- Result parsing.
- Finding normalization.

Deliverable: working host/network assessment.

## Phase 5 — Nuclei Integration

- Nuclei adapter.
- Template management.
- Rate limits.
- Result parsing.
- Finding normalization.

Deliverable: working Nuclei-based assessment.

## Phase 6 — OWASP ZAP Integration

- ZAP API integration.
- Automation Framework.
- Passive and active scan profiles.
- Alert parsing.
- Cancellation.

Deliverable: working web application assessment.

## Phase 7 — Vulnerability Intelligence

- CVE/CWE enrichment.
- Product/version matching.
- Knowledge Base.
- Patch guidance.
- Official references.

Deliverable: useful remediation guidance without AI.

## Phase 8 — AI and MCP

- MCP server.
- Provider adapters.
- Provider configuration.
- AI-assisted analysis.
- Caching.
- AI safety constraints.

Deliverable: optional AI-assisted vulnerability analysis.

## Phase 9 — Reporting

- PDF reports.
- HTML reports.
- JSON export.
- CSV export.

Deliverable: complete assessment reports.

## Phase 10 — Hardening and Release

- Security review.
- Integration tests.
- Resource benchmarking.
- Error recovery.
- Backup and restore.
- Deployment documentation.

Deliverable: stable self-hosted release.

# 18. FIRST TASK — START PHASE 1 NOW

Do not merely describe how Phase 1 should work.

Start implementing Phase 1 immediately.

First inspect the repository and identify whether it is empty or contains existing files.

Then:

1. Create the initial directory structure.
2. Create the root Docker Compose configuration.
3. Configure PostgreSQL and Redis.
4. Create the FastAPI application.
5. Create the Next.js application foundation.
6. Configure SQLAlchemy and Alembic.
7. Create initial database health checks.
8. Create `.env.example`.
9. Add a basic dashboard shell.
10. Add a README with exact setup instructions.

Use resource-conscious container settings appropriate for the specified 8 GB RAM environment.

Do not enable ZAP, Greenbone, or local AI inference in the initial deployment.

After implementation:

- Show the final directory tree.
- Explain how to configure environment variables.
- Provide exact commands to start the application.
- Provide exact commands to verify backend, frontend, PostgreSQL, and Redis.
- Run available tests and report actual results.
- Identify any remaining issues.

**Start Phase 1 implementation now. Do not respond with another architecture proposal or a generic development plan.**
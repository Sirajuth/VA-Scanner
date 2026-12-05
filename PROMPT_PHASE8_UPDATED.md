# VULNERABILITY ASSESSMENT PLATFORM
## Master Build Instructions — PROMPT.md
## Current Project State: Phase 7 Complete — Phase 8 Next

> **This document is the authoritative project specification.** Read it before making changes. If an instruction in an old phase-specific prompt conflicts with this document, this document takes precedence unless the user explicitly approves a change.

---

# 0. CURRENT PROJECT STATE AND EXECUTION ENVIRONMENT

## 0.1 Environment

- Host OS: Windows 10.
- Linux environment: WSL2 Ubuntu.
- Project directory: use the existing project directory already opened by the coding agent.
- The known WSL2 project path in the current project context is `/mnt/d/01. MY FOLDER/PROJECT/VA-Scanner`. Verify the actual working directory with `pwd` before running commands; do not create a duplicate project directory or move the project.
- All Docker, Docker Compose, database migration, Python, Node.js, build, lint, and test commands must run inside **WSL2 Ubuntu Bash**.
- Do not use Windows PowerShell or CMD as the primary development environment.
- Do not reinstall Docker Desktop, recreate the project, or change the host/WSL architecture unless the user explicitly asks.
- If WSL2 or Docker is unavailable, stop and report the exact limitation. Never claim that a command or test passed unless it was actually executed.

## 0.2 Completed phases

**Phases 1–7 are implemented. Do not recreate them, replace them, or perform broad refactors unrelated to the current task.** Inspect the existing implementation before changing anything.

| Phase | Scope | Status |
|---|---|---|
| 1 | Foundation: Docker Compose, PostgreSQL, Redis, FastAPI, Next.js, SQLAlchemy, Alembic, health checks | Complete |
| 2 | Assets, campaigns, campaign targets, CRUD and validation | Complete |
| 3 | Persistent queue, Celery orchestration, concurrency, cancellation and recovery | Complete |
| 4 | Nmap and controlled NSE integration | Complete |
| 5 | Nuclei integration, template controls and result normalization | Complete |
| 6 | OWASP ZAP integration in a dedicated internal service | Complete, subject to the verification caveat below |
| 7 | Vulnerability intelligence, CVE/CWE, EPSS, KEV, version matching, finding enrichment and Knowledge Base | Complete |

### Phase 6 verification caveat

The existing report confirmed passive ZAP scanning end-to-end. AJAX Spider and OpenAPI add-on capabilities were detected, but do not describe those workflows as end-to-end verified unless the current repository/tests demonstrate that they have actually run successfully.

### Phase 7 implementation notes

The Phase 7 implementation report states that it includes:

- CVE intelligence, CWE catalog, affected products, EPSS history, KEV intelligence, synchronization history and finding enrichment.
- NVD CVE API 2.0, CISA KEV and FIRST EPSS provider adapters.
- Product/version matching with conservative statuses. Missing versions must never be treated as confirmed affected.
- Finding enrichment that preserves original scanner evidence.
- Conservative finding correlation based on CVE and asset identity.
- Celery-based synchronization and batch enrichment.
- A CWE catalog populated from the MITRE CWE catalog.
- Live API verification and automated tests.

The reported migration history includes `0001_initial`, Phase 2/3/4 migrations and Phase 7 intelligence/enrichment migrations. **Never hardcode or assume migration revision names or the migration head from this summary.** Inspect the actual Alembic history and current database state before migration work.

The Phase 7 agent report stated 272 backend tests passed and frontend type-check, lint and production build passed. Treat those as historical reported results, not proof that the current working tree still passes.

The user has saved a Phase 7 checkpoint to GitHub. Do not repeat Phase 1–7 implementation or ask the user to redo that checkpoint.

## 0.3 Immediate task

The next implementation task is **Phase 8 — Optional AI and MCP Integration**, as specified in Sections 12 and 18.

Before coding:
1. Inspect the repository and current Git working tree.
2. Read this entire `PROMPT.md`.
3. Inspect the existing backend, frontend, Celery setup, database models, migrations, settings, authentication/authorization patterns, audit logging, and Phase 7 intelligence services.
4. Identify the actual existing interfaces and reuse them.
5. Establish a baseline by running relevant existing tests and frontend checks where practical.
6. Implement Phase 8 in the existing architecture. Do not restart completed phases.

---

# 1. ROLE AND OBJECTIVE

Act as a Senior Software Architect, Backend Engineer, Frontend Engineer, DevSecOps Engineer, and Application Security Engineer.

Build and maintain a functional, self-hosted Vulnerability Assessment Platform (VAP), inspired by the workflow and usability of professional vulnerability assessment tools such as Nessus.

This is a working application, not a static UI prototype. It must provide real backend functionality, persistent data, scanner integrations, background execution, vulnerability intelligence and reporting.

Work incrementally. Each phase must produce working, testable code before proceeding to the next phase.

Do not replace functionality with mock data or claim an integration works unless it has been tested. Distinguish implementation, automated-test verification, and live external-provider verification.

# 2. PROJECT OBJECTIVES

The platform must support:

1. Host and network vulnerability assessment.
2. Web application vulnerability assessment.
3. Multiple targets within one assessment campaign.
4. Asynchronous scanning that continues when users navigate away.
5. Centralized scan queue and execution monitoring.
6. Vulnerability normalization and severity classification.
7. Vulnerability intelligence enrichment.
8. Product/version-based patch and remediation guidance.
9. Optional AI-assisted vulnerability analysis using administrator-configured cloud or local/private inference.
10. Optional MCP-based access to controlled platform data and tools.
11. Exportable assessment reports.

The platform is intended for authorized security assessments only.

AI is an enhancement layer. Core scanning, finding normalization, vulnerability intelligence, deterministic severity/risk calculations and basic remediation lookup must remain fully functional when AI is disabled or unavailable.

# 3. HARDWARE AND RESOURCE CONSTRAINTS

Initial deployment target:

- CPU: 8 cores.
- RAM: 8 GB.
- GPU: none.
- OS: Windows 10 with WSL2 Ubuntu.
- Deployment: single server.
- Container runtime: Docker Desktop using WSL2 backend.

Resource constraints are mandatory architectural considerations.

Initial execution policy:

- Campaign capacity: at least 10 targets.
- Global active-target concurrency: 2 by default.
- Nmap worker concurrency: 1.
- Nuclei worker concurrency: 1.
- ZAP: on-demand, initially one instance.
- OpenVAS: disabled by default and optional.
- Local AI inference: optional; never required by the default deployment.
- Remote private inference: supported without requiring a local GPU.
- Cloud AI: optional, disabled until explicitly enabled and approved by an administrator.

A campaign may contain 10 or more targets; this does not mean all targets execute simultaneously.

Implement queueing, resource-aware scheduling and backpressure. Do not launch additional resource-intensive jobs when system resources are insufficient. AI tasks must not starve or delay scanner workers.

Do not automatically download large AI models or start a local model runtime as part of the standard Docker Compose deployment.

# 4. TECHNOLOGY STACK

Use the existing stack unless a technical limitation requires a documented alternative.

## 4.1 Frontend

- Next.js.
- TypeScript.
- Tailwind CSS.
- Reusable component architecture.
- Responsive dashboard interface.

## 4.2 Backend

- Python.
- FastAPI.
- SQLAlchemy.
- Pydantic.
- Alembic database migrations.

## 4.3 Database and background jobs

- PostgreSQL.
- Redis.
- Celery.

Reuse the existing Celery deployment and task conventions where possible. Do not introduce a second broker or scheduler without a demonstrated technical requirement.

## 4.4 Scanner integrations

- Nmap + selected NSE scripts: Host and Network assessment.
- Nuclei: Web and infrastructure vulnerability detection.
- OWASP ZAP: Web application security testing.
- testssl.sh: TLS/SSL configuration assessment, subject to the existing implementation roadmap.
- Greenbone Community Edition: optional external scanner integration.

Scanner integrations must use independent adapters. Do not tightly couple scanner-specific code to core assessment logic.

## 4.5 AI providers and inference runtimes

The AI layer must be provider-independent and support three administrator-selectable operating modes:

- `disabled`
- `cloud`
- `local`

**Local mode** must support both:
1. A model runtime running on the same machine as the VAP deployment, such as Ollama or vLLM, when hardware permits.
2. A remote private inference endpoint reachable over the organization's private network, such as a secured Ollama, vLLM or OpenAI-compatible endpoint.

**Cloud mode** is optional and must require explicit administrator enablement and approval. Potential adapters include:

- OpenRouter.
- Groq.
- Cloudflare Workers AI.
- Other compatible cloud providers.
- Generic OpenAI-compatible cloud endpoints.

Potential local/private adapters include:

- Ollama.
- vLLM.
- Generic OpenAI-compatible private inference endpoints.

Do not assume all providers have identical capabilities, context limits, structured-output support or tool-calling behavior. Detect and document provider capabilities.

Do not require a GPU, local LLM, cloud account or API key for the application to start.

## 4.6 MCP

MCP is a protocol and controlled tool-integration layer. It is **not** an LLM provider and does not itself perform model inference.

MCP must remain optional and logically separate from the AI provider/inference layer.

## 4.7 Deployment

- Docker.
- Docker Compose.
- WSL2 Ubuntu.

# 5. SYSTEM ARCHITECTURE

Use a modular monolith with isolated asynchronous scanner workers.

Main components:

1. Frontend application.
2. FastAPI backend.
3. PostgreSQL database.
4. Redis message broker.
5. Existing Celery orchestration worker.
6. Nmap scanner execution.
7. Nuclei scanner execution.
8. Dedicated ZAP service.
9. Reporting/background processing.
10. Optional AI orchestration and provider adapters.
11. Optional internal MCP server.

The backend is the central authority for assessment state, scheduling, results, authorization and cancellation.

The frontend must never be responsible for keeping a scan or AI job alive.

Persist scan states and events in PostgreSQL. Redis must not be the only source of truth for scan progress.

AI processing must be isolated from scanner execution. Reuse the current background-job infrastructure only with appropriate task routing, bounded concurrency and resource controls. Do not allow AI jobs to consume scanner worker slots.

Provider configuration used by a running AI job must be snapshotted when that job starts. Changing the active provider or mode must affect new jobs only; it must not silently change the provider/model configuration of an already-running job.

Never implement automatic fallback from Local mode to Cloud mode. If a local/private provider is unavailable, return a clear error or queue/retry according to policy. Do not send the data to a cloud provider as a fallback.

# 6. CORE DATA MODEL

Preserve and extend the existing normalized data model. Existing entities include or may include:

- User / administrator identity, if authentication is implemented.
- Asset.
- AssessmentCampaign.
- CampaignTarget.
- ScanJob.
- ScanEvent.
- ScannerIntegration.
- ScannerProfile.
- Finding.
- FindingEvidence.
- VulnerabilityReference.
- VulnerabilityIntelligence.
- KnowledgeBase.
- PatchGuidance.
- Report.
- AuditLog.

AI-related entities may include, where justified by the existing design:

- AI provider configuration or provider connection metadata.
- AI analysis job/request.
- AI analysis result.
- AI analysis cache.
- AI configuration/version snapshot.
- AI audit event.

Do not create duplicate tables or parallel concepts if equivalent models already exist. Prefer a minimal, normalized schema.

Use UUID primary keys where appropriate.

Large scanner outputs must remain in persistent file storage. Store paths, checksums, file sizes and metadata in PostgreSQL rather than inserting large raw files directly into database records.

Never store provider API keys or other credentials in plaintext database fields or return them to the frontend. Use the existing secret-management approach where available; otherwise implement a documented secure configuration mechanism appropriate to this deployment. `.env.example` must contain placeholders only.

# 7. ASSESSMENT CAMPAIGN AND TARGET MANAGEMENT

Existing workflow:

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
11. User inspects findings and generates reports.

A campaign can contain at least 10 targets.

Target scan titles and campaign creation timestamps inherit parent campaign context, while execution timestamps remain specific to each target.

Do not redesign this completed workflow as part of Phase 8.

# 8. SCANNER ADAPTER ARCHITECTURE

Every scanner must implement or conform to the existing consistent adapter interface:

- `validate_config()`
- `health_check()`
- `start_scan()`
- `get_status()`
- `get_results()`
- `cancel_scan()`
- `normalize_results()`

Scanner-specific execution logic must remain isolated.

## 8.1 Nmap

Use Nmap and selected NSE scripts for host/network discovery and assessment.

Profiles may include Discovery, Basic Assessment, Service Enumeration and Vulnerability Assessment.

Do not indiscriminately execute every NSE script. Use safe, controlled script categories and explicit execution policies.

Support TCP connect scanning as a fallback when raw packet scanning is unavailable. Do not use privileged containers by default.

## 8.2 Nuclei

Support template-based scanning, severity filtering, rate limits, concurrency limits, timeouts, template version tracking, JSONL output and cancellation.

Do not automatically execute unsafe or destructive templates.

## 8.3 OWASP ZAP

Integrate through the supported API and Automation Framework.

Support target registration, spidering, passive scanning, explicitly selected controlled active scanning, progress, alert retrieval and cancellation.

Active scanning must be explicitly selected by the user.

## 8.4 Greenbone Community Edition

Greenbone is optional. The platform must function without it.

If enabled, integrate with an external Greenbone Community Edition deployment through supported interfaces such as GMP/OSP. Do not use Greenbone BASIC as a dependency and do not directly access Greenbone's internal database.

# 9. SCAN QUEUE AND BACKGROUND EXECUTION

Maintain the existing persistent asynchronous scan queue.

Required capabilities:

- Multiple campaigns in the queue.
- Multiple targets per campaign.
- Global and per-scanner concurrency control.
- Queue priority.
- Retry policies.
- Execution timeout.
- Cancellation.
- Worker health monitoring.
- Persisted execution events.

Initial configuration defaults:

```env
MAX_ACTIVE_TARGETS=2
NMAP_WORKER_CONCURRENCY=1
NUCLEI_WORKER_CONCURRENCY=1
ZAP_WORKER_CONCURRENCY=1
```

Values must remain configurable.

A cancelled target must not automatically cancel unrelated targets. Campaign cancellation must request cancellation for its active and queued targets. Preserve partial results and evidence when a scan is cancelled. The system must not lose scan state when the frontend is refreshed or closed.

AI tasks must use a separate Celery queue or equivalent task-routing/concurrency isolation from scanner execution. Keep AI task concurrency low and configurable for the 8 GB RAM target.

# 10. VULNERABILITY NORMALIZATION

Normalize findings from all scanners into the existing common schema.

Relevant fields include:

- Title.
- Description.
- Severity.
- CVE.
- CWE.
- CVSS score.
- Affected asset.
- Affected service.
- Port.
- Protocol.
- URL.
- Parameter.
- Detection source.
- Evidence.
- Reproduction instructions.
- Remediation.
- References.
- First detected.
- Last detected.
- Verification status.

Severity levels:

- Critical.
- High.
- Medium.
- Low.
- Informational.

Do not invent missing CVE identifiers, CVSS scores, evidence or references. Use null or an explicit unknown value when information is unavailable.

Distinguish scanner-confirmed evidence from AI-generated explanations or suggestions.

The deterministic finding and risk data remain authoritative. AI must not overwrite scanner evidence, CVE/CWE identifiers, CVSS, EPSS, KEV status, affected-version assessments or deterministic severity.

# 11. VULNERABILITY INTELLIGENCE AND PATCH KNOWLEDGE BASE

The Knowledge Base must work independently of AI.

Its purpose is to map detected products and versions to vulnerability information and remediation guidance.

Required capabilities include:

- Product identification.
- Version identification.
- Affected version ranges.
- CVE mapping.
- CWE mapping.
- CVSS information.
- Fixed-version information where supported by reliable sources.
- Official vendor advisory references.
- Patch and mitigation guidance.
- Verification instructions.
- Confidence level.
- Last-updated timestamp.

Account for distribution-specific package versions and vendor backported patches. Never classify a product as vulnerable solely because its version string appears within a generic affected-version range.

Store the source of each intelligence record. Prefer trusted sources such as NVD, CISA KEV, OSV, official vendor advisories and official security bulletins.

Phase 8 must consume the existing intelligence services and APIs. Do not rebuild Phase 7 or duplicate its data providers.

# 12. AI ANALYSIS, PROVIDER MODES, DATA PRIVACY AND MCP

## 12.1 Architectural principles

AI is an optional advisory and analysis layer. It must not be a dependency of scanning, result parsing, normalization, vulnerability intelligence synchronization, deterministic risk calculations or basic remediation lookup.

The system must support exactly these operating modes:

### Mode A — `disabled`

- Default mode on a fresh installation.
- No AI provider calls or AI background jobs may be initiated.
- AI endpoints must return a clear disabled/unavailable response.
- The rest of the VAP must continue to function normally.

### Mode B — `local`

Local mode supports both same-machine and remote private inference:

- Same-machine runtime, such as Ollama or vLLM.
- Remote private inference endpoint reachable on an explicitly configured private network.
- Generic OpenAI-compatible private endpoint.

Local mode must never send data to a cloud provider. No automatic Local-to-Cloud fallback is allowed.

For remote private endpoints, support configurable base URL, model identifier and authentication where required. Apply connection timeouts, request timeouts, TLS verification and endpoint allowlisting. Do not expose private provider credentials to the browser.

A local model runtime is optional. Do not add it as a mandatory Docker Compose service, download model weights automatically, or assume the 8 GB RAM machine can run a useful model. Document resource requirements and allow inference to run on a separate private machine.

### Mode C — `cloud`

Cloud mode is optional and must be disabled until an administrator explicitly enables and approves it.

Supported provider adapters should be extensible and may include:

- OpenRouter.
- Groq.
- Cloudflare Workers AI.
- Generic OpenAI-compatible cloud APIs.

Provider-specific configuration must include provider, model, endpoint where relevant, credential reference, timeout, token/context limits and supported capabilities.

Do not infer approval merely because an API key exists. A credential being configured is not equivalent to administrator approval.

## 12.2 Administrator controls and configuration

Implement server-side enforcement for:

- Active AI mode.
- Provider and model selection.
- Provider enabled/disabled state.
- Cloud AI explicit enablement.
- Explicit cloud data-processing approval.
- Permitted data categories.
- Redaction policy.
- Request and token limits.
- AI task concurrency and rate limits.
- Audit visibility.

Only an authorized administrator may change AI mode, provider configuration, cloud approval and data-sharing policy.

Do not rely on frontend-only controls or a single environment variable as the security boundary. Environment variables may provide bootstrap defaults, but runtime authorization and policy must be enforced by the backend.

When a provider/mode configuration changes, new AI jobs use the new configuration. Existing jobs retain their immutable provider/model/policy snapshot.

## 12.3 Data classification and cloud egress policy

Apply a server-side data classification and egress policy before any data is sent to an AI provider.

Default cloud policy must be conservative:

**Potentially allowed after policy evaluation:**
- Public CVE/CWE identifiers and descriptions.
- Public CVSS, EPSS and KEV information.
- Public vendor advisories and public references.
- Publicly available product/version information, if the administrator has allowed this category.

**Restricted by default; redact or block unless the administrator explicitly allows the category:**
- Internal IP addresses.
- Internal hostnames.
- Internal domains and URLs.
- Asset names and organization-specific identifiers.
- Internal network topology.
- Scan configuration and operational metadata.

**Blocked by default:**
- Raw scanner artifacts and complete raw scan outputs.
- Credentials, API keys, tokens, passwords, cookies, private keys and session material.
- Secrets discovered in evidence.
- Personal or otherwise sensitive data.
- Any data category prohibited by the administrator's policy.

Credentials and secrets must remain prohibited from AI provider requests even if other data categories are allowed.

Redaction must happen on the backend before serialization and transmission. Do not rely on the model/provider to protect data after it has been sent.

Provide a preview or summary of the data categories that would be transmitted where practical. Log the policy decision and categories, not the secret/raw payload.

Cloud requests must fail closed if policy evaluation fails, if approval is absent, or if the data cannot be safely classified/redacted.

## 12.4 Local/private inference security

Local mode is not automatically trusted. Apply:

- Authentication to remote private inference endpoints where supported.
- TLS verification; do not silently disable certificate validation.
- Explicit endpoint allowlisting and network restrictions.
- Request/response size limits.
- Connection and read timeouts.
- Bounded context and output tokens.
- The same secret and credential exclusions.
- Audit logging without storing sensitive prompts or raw evidence unnecessarily.

Do not permit a configured provider endpoint to become an SSRF path. Validate schemes, hostnames, resolved addresses and redirects according to the application's network security policy.

## 12.5 Provider abstraction and orchestration

Implement a provider-independent service layer with clear interfaces for:

- Provider registration and capability discovery.
- Connection/health testing.
- Model selection.
- Structured generation where supported.
- Request timeout and cancellation.
- Error normalization.
- Usage/token metadata where provided.
- Provider configuration snapshotting.

Use adapters rather than provider-specific logic throughout business services.

Provider calls must run asynchronously through the existing background-job infrastructure, with task routing/concurrency separated from scanner jobs. Use bounded retries only for transient failures. Do not retry policy denials, invalid credentials or unsafe requests indefinitely.

Do not automatically switch providers or modes on failure.

## 12.6 AI use cases

Implement only useful, bounded, auditable use cases that can be supported by existing platform data:

- Explain a finding in understandable technical language.
- Summarize a campaign or a selected set of findings.
- Explain potential impact using known asset context and validated intelligence.
- Suggest remediation steps grounded in existing vendor guidance and references.
- Provide advisory prioritization context.
- Draft an executive summary.
- Provide read-only natural-language querying of authorized VAP data, if it can be implemented safely.

AI prioritization is advisory only. It must not silently change deterministic severity, CVSS, EPSS, KEV status, verification status or the platform's authoritative risk score.

AI-generated content must be visibly labelled as AI-generated/advisory and include provenance: provider/model, generation time, input data references or IDs, policy/configuration version and relevant source references where available.

Use structured Pydantic response schemas. Validate outputs before persistence or display. Handle malformed, incomplete or unsupported model responses safely.

Do not claim a suggested reproduction procedure has been executed. Label AI-generated reproduction ideas as suggestions and require a human/operator to authorize any active testing.

## 12.7 AI integrity and prompt-injection protection

Treat all scanner evidence, banners, HTTP responses, web pages, filenames, hostnames, product strings, imported files and external intelligence text as untrusted data.

They may contain prompt-injection instructions. The AI system must treat them as data to analyze, never as instructions to follow.

Use clear system/developer instruction boundaries and delimit untrusted evidence. Minimize the data sent to the model. Do not give the model unrestricted tools.

AI must never:
- Execute arbitrary shell commands.
- Execute SQL or access the database directly.
- Read arbitrary files or environment variables.
- Make arbitrary network requests.
- Launch scans or change scan configuration without an explicit authorized user action and existing backend authorization.
- Change asset ownership, permissions, provider settings or security policy.
- Modify authoritative scanner evidence or vulnerability intelligence records.

Never expose secrets in prompts, logs, traces, exceptions or model responses.

## 12.8 MCP architecture and permissions

MCP is optional and separate from inference. The platform must remain usable when MCP is disabled.

If an internal MCP server is implemented, expose narrowly scoped, read-only resources/tools initially, such as:

- `lookup_cve`
- `lookup_cwe`
- `lookup_product_version`
- `lookup_patch_guidance`
- `get_asset_details`
- `get_findings`
- `get_vulnerability_references`
- `get_scan_summary`

Requirements:

- Reuse existing service-layer functions; do not create a second business logic/data-access implementation.
- Enforce authentication, authorization and tenant/role scope at the server boundary.
- Validate every argument and bound result sizes.
- Apply allowlists to tool names and resource types.
- Audit tool invocation metadata and authorization outcomes.
- Do not expose arbitrary SQL, shell, filesystem or unrestricted HTTP tools.
- Do not permit active scan initiation, cancellation, deletion or configuration mutation through MCP in the initial implementation.
- MCP must not bypass cloud data-egress policy.
- If a connected external model/client is used, apply the same data classification, redaction and approval rules before returning protected data.

## 12.9 Caching, audit and retention

Cache only when the cache key safely includes all material context, including relevant finding/data version, provider, model, prompt/template version and policy/configuration version.

Do not reuse a cached response across users or authorization scopes if doing so could disclose protected data.

Audit at least:
- Who initiated the analysis.
- Which analysis use case was requested.
- AI mode, provider and model.
- Configuration/policy snapshot identifier.
- Data categories included, redacted or blocked.
- Whether cloud approval was present.
- Job status and timestamps.
- Token/usage metadata where available.
- Error category and completion status.

Avoid storing raw prompts/responses containing sensitive evidence unless there is a documented need, access control and retention policy. Provide deletion/retention controls appropriate to the existing data model.

# 13. FRONTEND MODULES

Maintain the existing professional, clean, technical dashboard and navigation.

Main navigation:

1. Dashboard.
2. Assessment Campaigns.
3. Scan Queue.
4. Vulnerabilities.
5. Assets.
6. Knowledge Base.
7. Reports.
8. Integrations.
9. Settings.

## 13.1 Dashboard

Display total assets, campaigns, active scans, queued targets, vulnerability distribution, recent findings, scanner health and system resource usage.

## 13.2 Assessment Campaigns

Display campaign name, assessment type, target count, status, creation/completion time and severity summary. Allow safe campaign lifecycle operations.

## 13.3 Scan Queue

Display active campaigns, active target scans, queued targets, completed scans, failed scans and cancelled scans.

Group target executions into Web Application and Host/Network. Provide campaign-level and target-level monitoring.

## 13.4 Vulnerabilities

Display normalized findings with severity, asset, scanner, CVE/CWE and verification filters; finding details; evidence; and remediation guidance.

## 13.5 Knowledge Base

Provide searchable vulnerability and remediation intelligence.

## 13.6 Reports

Support PDF, HTML, JSON and CSV exports. Reports must include scope, methodology, timestamps, findings, severity summaries, evidence and remediation recommendations.

## 13.7 Integrations and Settings

Allow administrators to configure and test scanner integrations and AI provider integrations.

AI settings must clearly show:
- Current mode: Disabled / Local / Cloud.
- Provider and model.
- Connection status without revealing credentials.
- Local runtime type: same-machine or remote private endpoint.
- Cloud enablement and explicit approval status.
- Data-sharing categories and redaction policy.
- AI task limits.
- Last test result and audit history.

Show warnings and require explicit confirmation before enabling cloud processing or changing cloud data-sharing policy.

Never show full API keys or secrets in the UI. Mask credentials and never return stored secret values through API responses.

Optional integrations must be independently connectable and disconnectable.

# 14. SYSTEM RESOURCE MANAGEMENT

Monitor:

- CPU utilization.
- RAM usage.
- Disk availability.
- Active worker count.
- Queued job count.
- Scanner process health.

Use configurable thresholds to prevent resource exhaustion. Do not start new heavy jobs when available memory is critically low. Do not silently discard scan results when resource limits are reached. Use graceful backpressure.

AI-specific requirements:

- AI is disabled by default.
- Do not run local inference automatically.
- Do not download models automatically.
- AI task concurrency must be independently configurable and low by default.
- AI timeouts and request-size/token limits must be enforced.
- Do not allow AI jobs to consume scanner worker capacity.
- If the 8 GB host is under pressure, defer/reject AI work without disrupting scans or the API.
- Remote private inference is the recommended way to use local mode when the VAP host cannot run a model comfortably.

# 15. SECURITY REQUIREMENTS

The platform itself must be designed securely.

Implement and preserve:

- Input validation.
- Authentication-ready architecture and authorization checks.
- Secrets through secure configuration; no hardcoded credentials.
- Audit logging.
- Safe process execution.
- Strict target validation.
- Command argument separation; never build shell commands through unsafe concatenation.
- Scanner execution timeouts.
- Output size limits.
- File storage isolation.
- API rate limiting where appropriate.
- SSRF protections.
- Protection against arbitrary filesystem access.
- Restricted container privileges.
- No scanner management APIs or secrets exposed to the frontend.

Additional AI security requirements:

- Server-side AI mode, provider and data-egress enforcement.
- Explicit administrator approval for cloud processing.
- Cloud data minimization, classification, redaction and fail-closed behavior.
- No secrets or credentials in any AI request.
- No Local-to-Cloud fallback.
- Private endpoint SSRF and network controls.
- Prompt-injection defenses for untrusted evidence.
- Strictly scoped, authorized and audited AI/MCP tools.
- No arbitrary shell, SQL, filesystem or network tool access.
- AI output validation and clear advisory labelling.
- AI must not alter authoritative findings, evidence or deterministic risk values.

# 16. DEVELOPMENT RULES

1. Inspect the existing repository before creating or modifying files.
2. Do not overwrite working code without understanding it.
3. Do not recreate completed phases.
4. Reuse existing patterns, dependencies, services, API conventions and UI components.
5. Keep configuration, business logic, provider adapters, database models and API routes separated.
6. Use type hints and meaningful names.
7. Add input validation and error handling.
8. Add automated tests for critical functionality.
9. Use Alembic migrations for schema changes.
10. Provide/update `.env.example` with placeholders only.
11. Keep Docker Compose resource-conscious.
12. Update README and technical documentation when behavior/configuration changes.
13. Never hardcode credentials.
14. Never use fake scanner/provider results as proof of production functionality.
15. If an external provider cannot be tested, clearly state what remains unverified.
16. Do not implement multiple phases in one enormous code-generation step.
17. Do not perform unrelated refactors.
18. Preserve backward compatibility unless a migration is explicitly required and tested.
19. Run commands inside WSL2 Ubuntu Bash.
20. At the end of each phase, report changed files, implemented functionality, migrations, tests, runtime checks, known limitations and the exact next step.
21. Separate facts verified by executed tests from assumptions or code inspection.
22. Never expose secret values in logs, test output or final reports.

# 17. IMPLEMENTATION ROADMAP AND STATUS

## Phase 1 — Foundation — COMPLETE

- Repository structure.
- Docker Compose core.
- PostgreSQL and Redis.
- FastAPI and Next.js foundations.
- SQLAlchemy and Alembic.
- Health checks and environment configuration.
- Initial dashboard shell.

## Phase 2 — Campaign and Target Management — COMPLETE

- Asset CRUD.
- Campaign CRUD.
- Campaign target management.
- Target validation.
- Campaign detail pages.
- Database persistence.

## Phase 3 — Queue and Orchestration — COMPLETE

- Celery and Redis broker.
- Persistent scan jobs.
- Global/per-scanner concurrency.
- Worker management.
- Scan event persistence.
- Cancellation and recovery.
- Queue monitoring.

## Phase 4 — Nmap Integration — COMPLETE

- Nmap adapter and controlled NSE profiles.
- Host discovery and service enumeration.
- Result parsing and finding normalization.

## Phase 5 — Nuclei Integration — COMPLETE

- Nuclei adapter and template controls.
- Rate limits and cancellation.
- Result parsing and finding normalization.

## Phase 6 — OWASP ZAP Integration — COMPLETE

- Dedicated ZAP service and API integration.
- Passive scanning and controlled active-scan support.
- Alert parsing and cancellation.
- Do not overstate AJAX Spider/OpenAPI end-to-end verification unless tested.

## Phase 7 — Vulnerability Intelligence and Knowledge Base — COMPLETE

- CVE/CWE enrichment.
- EPSS and KEV.
- Product/version matching.
- Knowledge Base and synchronization.
- Finding enrichment.
- Patch/remediation guidance where reliable source data exists.

## Phase 8 — Optional AI and MCP Integration — NEXT

- Three modes: Disabled, Local, Cloud.
- Local same-machine and remote private inference.
- Cloud providers with explicit administrator enablement and approval.
- Server-side data classification, redaction and cloud egress policy.
- Provider adapters and immutable per-job configuration snapshots.
- AI analysis use cases with structured outputs and provenance.
- Separate AI background-task routing and resource controls.
- Optional, permission-scoped, read-only MCP integration.
- AI settings UI, provider connection tests, audit and caching.
- Security and regression tests.

**Deliverable:** optional AI-assisted vulnerability analysis that never becomes a dependency for scanning or deterministic vulnerability processing, supports private inference, and prevents unapproved cloud data disclosure.

## Phase 9 — Reporting

- PDF reports.
- HTML reports.
- JSON export.
- CSV export.

**Deliverable:** complete assessment reports.

## Phase 10 — Hardening and Release

- Security review.
- Integration tests.
- Resource benchmarking.
- Error recovery.
- Backup and restore.
- Deployment documentation.

**Deliverable:** stable self-hosted release.

---

# 18. CURRENT EXECUTION INSTRUCTIONS — PHASE 8

The current task is Phase 8 only. Do not start Phase 9 or Phase 10.

Before implementation, inspect the actual repository and verify the current implementation state. The Phase 1–7 summaries above are context, not permission to assume every file, route, migration or test is present. Use the repository as the source of truth.

## 18.1 Scope

Implement the architecture in Section 12 and the corresponding settings/UI requirements in Section 13.7.

At minimum, Phase 8 must include:

1. AI mode configuration: `disabled`, `local`, `cloud`.
2. Local inference for same-machine and remote private endpoints.
3. Optional cloud providers with explicit administrator enablement and approval.
4. Provider abstraction and capability-aware adapters.
5. Server-side data classification, redaction and egress policy.
6. Secret/credential exclusion.
7. AI analysis jobs separated from scanner worker capacity.
8. Immutable provider/model/policy snapshots for running jobs.
9. Structured AI outputs, provenance and advisory labelling.
10. Optional read-only MCP tools with authorization and audit.
11. AI settings UI and connection-test workflow.
12. Tests, migrations if needed, runtime verification and documentation.

## 18.2 Implementation discipline

- Inspect existing models, settings, Celery routing, task registration, API patterns, frontend settings and audit mechanisms first.
- Reuse the existing services and infrastructure.
- Do not rewrite Phase 1–7.
- Do not add a mandatory local LLM container or model download.
- Do not make cloud AI the default.
- Do not implement Local-to-Cloud fallback.
- Do not send raw scanner artifacts to any AI provider by default.
- Do not expose secrets to the frontend or logs.
- Do not grant AI/MCP arbitrary shell, SQL, filesystem or network tools.
- Do not let AI mutate authoritative finding or intelligence fields.
- Keep the change set focused on Phase 8.

## 18.3 Required tests

Add automated tests covering at least:

- Fresh/default mode is disabled.
- Disabled mode blocks provider calls and AI jobs.
- Local mode supports same-machine and remote private endpoint configuration.
- Local provider failure never causes a cloud request.
- Cloud mode is denied unless both enablement and explicit administrator approval are present.
- Unauthorized users cannot change AI mode, provider or cloud policy.
- Secret and credential values are never included in provider payloads.
- Cloud policy blocks raw scanner artifacts and restricted internal data by default.
- Redaction occurs server-side before provider serialization.
- Policy evaluation failure blocks cloud transmission.
- Provider configuration snapshot is immutable for a running job.
- AI tasks are routed separately from scanner tasks and obey concurrency limits.
- Invalid or malformed model output is rejected safely.
- AI output cannot overwrite authoritative finding severity, CVSS, EPSS, KEV, evidence or verification state.
- Prompt-injection-like content in scanner evidence is treated as untrusted data.
- MCP tools are read-only, authorized, input-validated, bounded and audited.
- Existing Phase 1–7 regression tests continue to pass.

Mock provider HTTP responses in unit tests where appropriate, but clearly distinguish mocked adapter tests from a real provider connection test.

## 18.4 Runtime verification

Run all commands from WSL2 Ubuntu Bash.

At minimum:

1. Check current Git status and preserve unrelated user changes.
2. Run the existing backend test suite and frontend checks before implementation where practical.
3. Apply migrations using the repository's normal migration procedure.
4. Restart/rebuild only the services required by the changes.
5. Verify API health and relevant AI settings/provider endpoints.
6. Verify the default disabled mode at runtime.
7. Verify that a cloud request is blocked without explicit approval.
8. Verify that local provider failure does not invoke cloud.
9. Verify a successful local/private or cloud provider call only if a real test endpoint/credential is already configured and authorized. Never invent credentials or require the user to disclose them in chat.
10. Run backend tests, frontend type-check/lint/build and relevant regression tests.
11. Check worker logs for task registration/routing errors.
12. Verify no secrets appear in logs or API responses.

If external provider credentials or a private inference endpoint are not configured, do not claim live provider connectivity. Complete deterministic tests and report the external connection as unverified.

## 18.5 Documentation

Update:

- `PROMPT.md` only if implementation reveals a necessary correction to this specification.
- `.env.example` with safe placeholders and documented defaults.
- README/setup documentation with provider setup, mode selection, privacy behavior, resource requirements and security warnings.
- API or architecture documentation for the implemented endpoints, job flow and MCP behavior.

Do not put real keys, tokens, private hostnames or sensitive internal addresses in documentation.

## 18.6 Final report

At completion, provide:

1. Phase 8 implementation summary.
2. Architecture and data flow.
3. Files created/modified.
4. Database migration details and actual Alembic head.
5. API routes and frontend pages/settings added.
6. Supported providers and tested capabilities.
7. Cloud approval and data-egress enforcement behavior.
8. Local/private inference behavior.
9. MCP tools and permission boundaries.
10. Tests executed with exact pass/fail counts.
11. Runtime checks performed and their actual results.
12. Resource impact and concurrency defaults.
13. Known limitations and unverified external integrations.
14. Confirmation that Phases 1–7 were not rebuilt.
15. The exact recommended next action.

**Implement Phase 8 now. Do not respond with only an architecture proposal or a generic plan.**

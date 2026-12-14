const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000"

export const API_BASE_URL = API_URL

// --- Bearer token handling (Phase 10 auth) ----------------------------------
// The JWT is held in memory ONLY. It is deliberately NOT persisted to
// localStorage/sessionStorage so that an XSS cannot steal a long-lived token.
// On reload the user re-authenticates (or uses the refresh flow if enabled).
let _accessToken: string | null = null
let _onUnauthorized: (() => void) | null = null

export function setAccessToken(token: string | null) {
  _accessToken = token
}

export function getAccessToken(): string | null {
  return _accessToken
}

export function setUnauthorizedHandler(handler: (() => void) | null) {
  _onUnauthorized = handler
}

/**
 * Structured API error. The `message` is always safe to show a user (never a raw
 * backend exception, stack trace, SQL, or internal URL). `raw` is empty unless
 * the backend supplied a clean, human-readable detail.
 */
export class ApiError extends Error {
  status: number
  fieldErrors?: Array<{ line: number; input: string; message: string }>

  constructor(message: string, status: number, fieldErrors?: Array<{ line: number; input: string; message: string }>) {
    super(message)
    this.name = "ApiError"
    this.status = status
    this.fieldErrors = fieldErrors
  }
}

/** Reduce a backend error envelope to a user-facing message. */
function extractApiError(status: number, bodyText: string): ApiError {
  let detail = ""
  let fieldErrors: Array<{ line: number; input: string; message: string }> | undefined
  try {
    const parsed = JSON.parse(bodyText)
    const err = parsed?.error ?? parsed
    if (typeof err?.detail === "string") detail = err.detail
    if (Array.isArray(err?.errors)) fieldErrors = err.errors
  } catch {
    // Non-JSON body: keep detail empty so we fall back to a generic message.
  }
  const message = safeApiDetail(detail, status)
  return new ApiError(message, status, fieldErrors)
}

/** Return only a bounded, non-diagnostic backend message safe for display. */
function safeApiDetail(detail: string, status: number): string {
  const fallback = GENERIC_STATUS_MESSAGES[status] || "The request could not be completed."
  const value = detail.trim()
  if (!value || value.length > 400) return fallback
  if (
    /traceback|sqlalchemy|stack trace|internal server|exception|\\\/app\\\/|\\\/tmp\\\/|redis:\\\/\\\/|postgres(?:ql)?:\\\/\\\/|celery|uuid\(|select\s+.+\s+from/i.test(
      value,
    )
  ) {
    return fallback
  }
  return value
}

/** One safe error-message strategy for all frontend callers. */
export function getErrorMessage(error: unknown, fallback: string): string {
  return error instanceof ApiError ? error.message : fallback
}

const GENERIC_STATUS_MESSAGES: Record<number, string> = {
  400: "The request could not be processed.",
  401: "You need to sign in to continue.",
  403: "You do not have permission to do that.",
  404: "That item could not be found.",
  409: "That action conflicts with the current state.",
  422: "Some of the provided values are not valid.",
  429: "Too many requests. Please wait a moment and try again.",
  500: "Something went wrong on the server. Please try again.",
  502: "The service is temporarily unavailable.",
  503: "The service is temporarily unavailable.",
  504: "The request timed out. Please try again.",
}

export async function request<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  }
  if (_accessToken) {
    headers["Authorization"] = `Bearer ${_accessToken}`
  }
  let res: Response
  try {
    res = await fetch(`${API_URL}${path}`, {
      headers,
      ...options,
    })
  } catch {
    throw new ApiError(
      "Unable to reach the server. Check your connection and try again.",
      0,
    )
  }
  if (!res.ok) {
    if (res.status === 401 && _onUnauthorized) {
      _onUnauthorized()
    }
    throw extractApiError(res.status, await res.text())
  }
  // DELETE endpoints commonly return 204 No Content. Calling res.json() on an
  // empty body made successful deletes look like frontend failures.
  if (res.status === 204) return undefined as T
  const text = await res.text()
  if (!text) return undefined as T
  try {
    return JSON.parse(text) as T
  } catch {
    throw new ApiError("The server returned an unexpected response.", res.status)
  }
}

export const api = {
  health: () => request<{ status: string }>("/api/v1/health"),
  dbHealth: () => request<{ status: string; database: string }>("/api/v1/health/db"),
  redisHealth: () =>
    request<{ status: string; redis: string }>("/api/v1/health/redis"),
  ready: () => request<{ status: string }>("/api/v1/health/ready"),

  // --- Dashboard (real aggregate data) ---
  dashboard: () =>
    request<{
      assets: { total: number }
      campaigns: { total: number }
      jobs: {
        total: number; pending: number; queued: number; running: number;
        completed: number; failed: number; cancelled: number;
      }
      findings: { total: number; severity: Record<string, number> }
      recent_jobs: Array<{
        id: string; scanner_type: string; scanner_label: string; status: string;
        display_name: string | null; target: string | null; progress_state: string;
        created_at: string | null;
      }>
      recent_campaigns: Array<{
        id: string; name: string; assessment_type: string; status: string;
        target_count: number; created_at: string | null;
      }>
      trend: Array<{ date: string; scans: number; findings: number }>
    }>("/api/v1/scans/dashboard"),

  // --- Assets ---
  assets: {
    list: (params?: { page?: number; per_page?: number; asset_type?: string; search?: string }) => {
      const qs = new URLSearchParams(params as Record<string, string>).toString()
      return request<{ items: any[]; meta: any }>(`/api/v1/assets${qs ? "?" + qs : ""}`)
    },
    create: (body: any) => request<any>("/api/v1/assets", { method: "POST", body: JSON.stringify(body) }),
    get: (id: string) => request<any>(`/api/v1/assets/${id}`),
    update: (id: string, body: any) => request<any>(`/api/v1/assets/${id}`, { method: "PUT", body: JSON.stringify(body) }),
    delete: (id: string) => request<any>(`/api/v1/assets/${id}`, { method: "DELETE" }),
  },

  // --- Campaigns ---
  campaigns: {
    list: (params?: { page?: number; per_page?: number; status?: string; assessment_type?: string; search?: string }) => {
      const qs = new URLSearchParams(params as Record<string, string>).toString()
      return request<{ items: any[]; meta: any }>(`/api/v1/campaigns${qs ? "?" + qs : ""}`)
    },
    create: (body: any) => request<any>("/api/v1/campaigns", { method: "POST", body: JSON.stringify(body) }),
    get: (id: string) => request<any>(`/api/v1/campaigns/${id}`),
    update: (id: string, body: any) => request<any>(`/api/v1/campaigns/${id}`, { method: "PUT", body: JSON.stringify(body) }),
    updateStatus: (id: string, body: any) => request<any>(`/api/v1/campaigns/${id}/status`, { method: "PUT", body: JSON.stringify(body) }),
    delete: (id: string) => request<any>(`/api/v1/campaigns/${id}`, { method: "DELETE" }),
  },

  // --- Campaign targets ---
  campaignTargets: {
    list: (campaignId: string) => request<any>(`/api/v1/campaigns/${campaignId}/targets`),
    add: (campaignId: string, body: any) => request<any>(`/api/v1/campaigns/${campaignId}/targets`, { method: "POST", body: JSON.stringify(body) }),
    get: (campaignId: string, targetId: string) => request<any>(`/api/v1/campaigns/${campaignId}/targets/${targetId}`),
    remove: (campaignId: string, targetId: string) => request<any>(`/api/v1/campaigns/${campaignId}/targets/${targetId}`, { method: "DELETE" }),
    removeMany: (campaignId: string, body: any) => request<any>(`/api/v1/campaigns/${campaignId}/targets`, { method: "DELETE", body: JSON.stringify(body) }),
    /** Validate multiline bulk input for a type (campaign create, no id yet). */
    validateByType: (assessmentType: string, input: string) =>
      request<{ valid: boolean; parsed: Array<{ line: number; name: string; target: string }>; errors: Array<{ line: number; input: string; message: string }> }>(
        `/api/v1/campaigns/targets/validate`,
        { method: "POST", body: JSON.stringify({ assessment_type: assessmentType, input }) },
      ),
    /** Validate multiline bulk input without persisting. Returns per-line errors. */
    bulkValidate: (campaignId: string, input: string) =>
      request<{ valid: boolean; parsed: Array<{ line: number; name: string; target: string }>; errors: Array<{ line: number; input: string; message: string }> }>(
        `/api/v1/campaigns/${campaignId}/targets/bulk/validate`,
        { method: "POST", body: JSON.stringify({ input }) },
      ),
    /** Persist validated multiline bulk input. */
    bulkAdd: (campaignId: string, input: string) =>
      request<{ created: number; items: any[] }>(
        `/api/v1/campaigns/${campaignId}/targets/bulk`,
        { method: "POST", body: JSON.stringify({ input }) },
      ),
  },

  // --- Scan jobs ---
  scans: {
    list: (params?: { campaign_id?: string; scanner_type?: string; status?: string }) => {
      const qs = new URLSearchParams(params as Record<string, string>).toString()
      return request<any[]>(`/api/v1/scans${qs ? "?" + qs : ""}`)
    },
    create: (body: any) => request<any>("/api/v1/scans", { method: "POST", body: JSON.stringify(body) }),
    get: (id: string) => request<any>(`/api/v1/scans/${id}`),
    events: (id: string) => request<any[]>(`/api/v1/scans/events/${id}`),
    cancel: (id: string) => request<any>(`/api/v1/scans/${id}/cancel`, { method: "POST" }),
    retry: (id: string) => request<any>(`/api/v1/scans/${id}/retry`, { method: "POST" }),
    dispatch: (id: string) => request<any>(`/api/v1/scans/${id}/dispatch`, { method: "POST" }),
    delete: (id: string) => request<any>(`/api/v1/scans/${id}`, { method: "DELETE" }),
    reconcile: () => request<any>("/api/v1/scans/reconcile", { method: "POST" }),
    queue: (params?: { status?: string; campaign_id?: string; scanner_type?: string; limit?: number; offset?: number }) => {
      const qs = new URLSearchParams(params as Record<string, string>).toString()
      return request<any[]>(`/api/v1/scans/queue${qs ? "?" + qs : ""}`)
    },
    stats: () => request<{
      total: number; pending: number; queued: number; running: number;
      completed: number; failed: number; cancelled: number;
      max_active: number; active_count: number;
    }>("/api/v1/scans/queue/stats"),
    campaignProgress: (campaignId: string) => request<{
      campaign_id: string; status: string; total_targets: number;
      total_jobs: number; pending: number; queued: number; running: number;
      completed: number; failed: number; cancelled: number;
      progress_percent: number; started_at: string | null;
      completed_at: string | null; cancelled_at: string | null;
    }>(`/api/v1/scans/campaigns/${campaignId}/progress`),
    startCampaign: (campaignId: string, body: {
      scanner_type: string
      profile?: string
      config?: any
      authorization_acknowledged?: boolean
    }) =>
      request<any>(`/api/v1/scans/campaigns/${campaignId}/start`, { method: "POST", body: JSON.stringify(body) }),
    cancelCampaign: (campaignId: string) =>
      request<any>(`/api/v1/scans/campaigns/${campaignId}/cancel`, { method: "POST" }),

    // Individual combined assessment: one target -> all applicable scanners.
    startAssessment: (body: {
      campaign_target_id?: string
      asset_id?: string
      target?: string
      name?: string
      profile?: string
      config?: Record<string, any>
      authorization_acknowledged: boolean
      active_scan_confirmed?: boolean
    }) => request<any>("/api/v1/scans/assess", { method: "POST", body: JSON.stringify(body) }),

    /** Classify a raw target and report applicable scanners (no scan started). */
    previewTarget: (target: string) =>
      request<{
        valid: boolean
        error: string | null
        target?: string
        normalized?: string
        target_type: string | null
        scanners: string[]
        skipped: Array<{ scanner_type: string; reason: string }>
      }>("/api/v1/scans/assess/preview", { method: "POST", body: JSON.stringify({ target }) }),

    // Individual assessments (list + detail + cancel + management).
    individualList: (params?: { include_archived?: boolean }) => {
      const qs = params?.include_archived ? "?include_archived=true" : ""
      return request<any[]>(`/api/v1/scans/individual${qs}`)
    },
    individualGet: (targetId: string) => request<any>(`/api/v1/scans/individual/${targetId}`),
    individualCancel: (targetId: string) =>
      request<any>(`/api/v1/scans/individual/${targetId}/cancel`, { method: "POST" }),
    individualUpdate: (
      targetId: string,
      body: {
        name?: string
        target?: string
        profile?: string
        config?: Record<string, any>
        authorization_acknowledged?: boolean
      },
    ) =>
      request<any>(`/api/v1/scans/individual/${targetId}`, {
        method: "PUT",
        body: JSON.stringify(body),
      }),
    individualArchive: (targetId: string, reason?: string) =>
      request<any>(`/api/v1/scans/individual/${targetId}/archive`, {
        method: "POST",
        body: JSON.stringify({ reason: reason ?? null }),
      }),
    individualRestore: (targetId: string) =>
      request<any>(`/api/v1/scans/individual/${targetId}/restore`, { method: "POST" }),
    individualRun: (
      targetId: string,
      body: {
        profile?: string
        config?: Record<string, any>
        authorization_acknowledged: boolean
        active_scan_confirmed?: boolean
      },
    ) =>
      request<any>(`/api/v1/scans/individual/${targetId}/run`, {
        method: "POST",
        body: JSON.stringify(body),
      }),

    // Campaign-wide per-target / per-scanner progress breakdown.
    campaignProgressDetail: (campaignId: string) =>
      request<{
        campaign_id: string
        campaign_name: string
        status: string
        total_targets: number
        completed_targets: number
        total_jobs: number
        progress_percent: number
        status_counts: Record<string, number>
        targets: Array<{
          target_id: string
          title: string
          target: string
          target_type: string
          status: string
          total_jobs: number
          finished_jobs: number
          completed: number
          failed: number
          cancelled: number
          active: number
          progress_percent: number
          jobs: Array<{
            id: string
            scanner_type: string
            scanner_label: string
            status: string
            progress_state: string
            display_name: string
          }>
        }>
      }>(`/api/v1/scans/campaigns/${campaignId}/detail`),
  },

  // --- Findings ---
  findings: {
    list: (params?: { campaign_id?: string; asset_id?: string; severity?: string; detection_source?: string; cve_id?: string; verification_status?: string; search?: string }) => {
      const qs = new URLSearchParams(params as Record<string, string>).toString()
      return request<any[]>(`/api/v1/findings${qs ? "?" + qs : ""}`)
    },
    get: (id: string) => request<any>(`/api/v1/findings/${id}`),
    verify: (id: string, body: any) => request<any>(`/api/v1/findings/${id}/verify`, { method: "PUT", body: JSON.stringify(body) }),
  },

  // --- Nmap integration (Phase 4) ---
  nmap: {
    health: () => request<any>("/api/v1/nmap/health"),
    profiles: () =>
      request<{
        profiles: Array<{
          name: string
          label: string
          description: string
          min_timeout_seconds: number
          max_timeout_seconds: number
          allowed_overrides: string[]
          defaults: Record<string, any>
        }>
        defaults: Record<string, any>
        limits: Record<string, any>
      }>("/api/v1/nmap/profiles"),
    nseCatalog: () =>
      request<{
        profiles: Array<{ name: string; label: string; description: string; scripts: string[] }>
        scripts: Array<{
          script_id: string
          summary: string
          category: string
          title: string | null
          severity: string | null
          cves: string[]
          installed: boolean | null
        }>
        inventory_available: boolean
        approved_script_count: number
      }>("/api/v1/nmap/nse-catalog"),
    validate: (body: {
      profile: string
      config: Record<string, any>
      campaign_target_id?: string
      asset_id?: string
    }) => request<any>("/api/v1/nmap/validate", { method: "POST", body: JSON.stringify(body) }),
    start: (body: {
      campaign_target_id?: string
      asset_id?: string
      profile: string
      config: Record<string, any>
      authorization_acknowledged: boolean
    }) => request<any>("/api/v1/nmap/scans", { method: "POST", body: JSON.stringify(body) }),
    results: (id: string) => request<any>(`/api/v1/nmap/scans/${id}/results`),
    hosts: (id: string) => request<any[]>(`/api/v1/nmap/scans/${id}/hosts`),
    ports: (id: string) => request<any[]>(`/api/v1/nmap/scans/${id}/ports`),
    nse: (id: string) => request<any[]>(`/api/v1/nmap/scans/${id}/nse`),
    artifacts: (id: string) => request<any[]>(`/api/v1/nmap/scans/${id}/artifacts`),
    artifactUrl: (id: string, artifactId: string) =>
      `${API_URL}/api/v1/nmap/scans/${id}/artifacts/${artifactId}`,
  },

    // --- Nuclei integration (Phase 5) ---
    nuclei: {
      health: () => request<any>("/api/v1/nuclei/health"),
      version: () =>
        request<{ pinned_version: string; detected_version: string | null; ok: boolean; message: string }>(
          "/api/v1/nuclei/version"
        ),
      templatesStatus: () =>
        request<{
          template_dir: string
          available: boolean
          template_count: number
          pinned_nuclei_version: string
          note: string
        }>("/api/v1/nuclei/templates/status"),
      templatesCatalog: () =>
        request<{
          template_dir: string
          available: boolean
          template_count: number
          categories: string[]
          blocked_tags: string[]
          policy: string
        }>("/api/v1/nuclei/templates/catalog"),
      updateStatus: () => request<any>("/api/v1/nuclei/templates/update-status"),
      profiles: () =>
        request<{
          profiles: Array<{
            name: string
            label: string
            description: string
            min_timeout_seconds: number
            max_timeout_seconds: number
            allowed_overrides: string[]
            defaults: Record<string, any>
          }>
          defaults: Record<string, any>
          limits: Record<string, any>
        }>("/api/v1/nuclei/profiles"),
      profile: (name: string) => request<any>(`/api/v1/nuclei/profiles/${name}`),
      validate: (body: {
        profile: string
        config: Record<string, any>
        campaign_target_id?: string
        asset_id?: string
      }) => request<any>("/api/v1/nuclei/validate", { method: "POST", body: JSON.stringify(body) }),
      start: (body: {
        campaign_target_id?: string
        asset_id?: string
        profile: string
        config: Record<string, any>
        authorization_acknowledged: boolean
      }) => request<any>("/api/v1/nuclei/scans", { method: "POST", body: JSON.stringify(body) }),
      results: (id: string) => request<any>(`/api/v1/nuclei/scans/${id}/results`),
      findings: (id: string) => request<any[]>(`/api/v1/nuclei/scans/${id}/findings`),
      artifacts: (id: string) => request<any[]>(`/api/v1/nuclei/scans/${id}/artifacts`),
      statistics: (id: string) => request<any>(`/api/v1/nuclei/scans/${id}/statistics`),
      artifactUrl: (id: string, artifactId: string) =>
        `${API_URL}/api/v1/nuclei/scans/${id}/artifacts/${artifactId}`,
    },

    // --- OWASP ZAP integration (Phase 6) ---
    zap: {
      health: () => request<any>("/api/v1/zap/health"),
      version: () =>
        request<{ pinned_version: string; detected_version: string | null; ok: boolean; message: string }>(
          "/api/v1/zap/version"
        ),
      capabilities: () =>
        request<{
          enabled: boolean
          version: string | null
          pinned_version: string
          version_matches_pinned: boolean | null
          ajax_spider_available: boolean
          openapi_available: boolean
          api_key_configured: boolean
          reason: string | null
        }>("/api/v1/zap/capabilities"),
      policies: () =>
        request<{
          active_policy: string
          blocked_active_scanner_ids: string[]
          policy: string
          severity_note: string
        }>("/api/v1/zap/policies"),
      profiles: () =>
        request<{
          profiles: Array<{
            name: string
            label: string
            description: string
            min_timeout_seconds: number
            max_timeout_seconds: number
            default_scan_mode: string
            allows_active: boolean
            allowed_overrides: string[]
            defaults: Record<string, any>
          }>
          defaults: Record<string, any>
          limits: Record<string, any>
        }>("/api/v1/zap/profiles"),
      profile: (name: string) => request<any>(`/api/v1/zap/profiles/${name}`),
      validate: (body: {
        profile: string
        config: Record<string, any>
        campaign_target_id?: string
        asset_id?: string
      }) => request<any>("/api/v1/zap/validate", { method: "POST", body: JSON.stringify(body) }),
      openapiImport: (body: {
        campaign_target_id?: string
        asset_id?: string
        openapi_url: string
      }) => request<any>("/api/v1/zap/openapi/import", { method: "POST", body: JSON.stringify(body) }),
      start: (body: {
        campaign_target_id?: string
        asset_id?: string
        profile: string
        config: Record<string, any>
        authorization_acknowledged: boolean
        active_scan_confirmed: boolean
      }) => request<any>("/api/v1/zap/scans", { method: "POST", body: JSON.stringify(body) }),
      results: (id: string) => request<any>(`/api/v1/zap/scans/${id}/results`),
      alerts: (id: string) => request<any[]>(`/api/v1/zap/scans/${id}/alerts`),
      statistics: (id: string) => request<any>(`/api/v1/zap/scans/${id}/statistics`),
      progress: (id: string) => request<any>(`/api/v1/zap/scans/${id}/progress`),
      artifacts: (id: string) => request<any[]>(`/api/v1/zap/scans/${id}/artifacts`),
      artifactUrl: (id: string, artifactId: string) =>
        `${API_URL}/api/v1/zap/scans/${id}/artifacts/${artifactId}`,
    },

    // --- Intelligence & Knowledge Base (Phase 7) ---
    intelligence: {
      status: () =>
        request<{
          nvd: { record_count: number; is_running: boolean; last_success: string | null; last_attempt: string | null; last_attempt_status: string | null; last_error: string | null }
          kev: { record_count: number; is_running: boolean; last_success: string | null; last_attempt: string | null; last_attempt_status: string | null; last_error: string | null }
          epss: { record_count: number; is_running: boolean; last_success: string | null; last_attempt: string | null; last_attempt_status: string | null; last_error: string | null }
        }>("/api/v1/intelligence/status"),
      cves: (params?: {
        q?: string; vendor?: string; product?: string; severity?: string;
        is_kev?: boolean; min_cvss?: number; max_cvss?: number;
        published_after?: string; published_before?: string;
        page?: number; per_page?: number;
      }) => {
        const qs = new URLSearchParams(params as Record<string, string>).toString()
        return request<{ items: any[]; meta: { total: number; page: number; per_page: number; pages: number } }>(`/api/v1/intelligence/cves${qs ? "?" + qs : ""}`)
      },
      cve: (cveId: string) => request<any>(`/api/v1/intelligence/cves/${cveId}`),
      epss: (cveId: string) => request<any>(`/api/v1/intelligence/epss/${cveId}`),
      epssHistory: (cveId: string) => request<any[]>(`/api/v1/intelligence/epss/${cveId}/history`),
      kev: (params?: { vendor?: string; product?: string; ransomware?: boolean; page?: number; per_page?: number }) => {
        const qs = new URLSearchParams(params as Record<string, string>).toString()
        return request<{ items: any[]; meta: { total: number; page: number; per_page: number; pages: number } }>(`/api/v1/intelligence/kev${qs ? "?" + qs : ""}`)
      },
      kevEntry: (cveId: string) => request<any>(`/api/v1/intelligence/kev/${cveId}`),
      products: (params?: { vendor?: string; product?: string; page?: number; per_page?: number }) => {
        const qs = new URLSearchParams(params as Record<string, string>).toString()
        return request<{ items: any[]; meta: { total: number; page: number; per_page: number; pages: number } }>(`/api/v1/intelligence/products${qs ? "?" + qs : ""}`)
      },
      assess: (body: { vendor?: string; product?: string; version?: string; cpe?: string; ecosystem?: string }) =>
        request<any>("/api/v1/intelligence/assess", { method: "POST", body: JSON.stringify(body) }),
      enrich: (findingIds: string[]) =>
        request<any[]>("/api/v1/intelligence/enrich", { method: "POST", body: JSON.stringify({ finding_ids: findingIds }) }),
      enrichment: (findingId: string) => request<any>(`/api/v1/intelligence/enrichment/${findingId}`),
      correlation: (params?: { cve_id?: string; asset?: string }) => {
        const qs = new URLSearchParams(params as Record<string, string>).toString()
        return request<{
          clusters: Array<{
            cluster_id: string; cve_id: string | null; asset_identity: string | null;
            observation_count: number;
            observations: Array<{
              finding_id: string; title: string; severity: string; detection_source: string;
              cve_id: string | null; affected_asset: string | null; port: number | null;
              protocol: string | null; url: string | null; verification_status: string;
            }>
          }>
          total_clusters: number; correlated_findings: number;
        }>(`/api/v1/intelligence/correlation${qs ? "?" + qs : ""}`)
      },
      createEnrichmentJob: (findingIds: string[]) =>
        request<{ id: string; status: string; total_findings: number }>(
          "/api/v1/intelligence/enrichment/jobs",
          { method: "POST", body: JSON.stringify({ finding_ids: findingIds }) }
        ),
      enrichmentJob: (jobId: string) =>
        request<{
          id: string; status: string; total_findings: number; enriched: number;
          skipped_no_cve: number; failed: number; error_summary: string | null;
          started_at: string; completed_at: string | null; results: string | null;
        }>(`/api/v1/intelligence/enrichment/jobs/${jobId}`),
      triggerSync: (body: { provider: string; sync_type?: string }) =>
        request<any>("/api/v1/intelligence/sync", { method: "POST", body: JSON.stringify(body) }),
      syncHistory: (params?: { provider?: string; status?: string; limit?: number; page?: number; per_page?: number }) => {
        const qs = new URLSearchParams(params as Record<string, string>).toString()
        return request<{ items: any[]; meta: { total: number; page: number; per_page: number; pages: number } }>(`/api/v1/intelligence/sync/history${qs ? "?" + qs : ""}`)
      },
      syncDetails: (syncId: string) => request<any>(`/api/v1/intelligence/sync/${syncId}`),
    },

    // --- Optional AI integration (Phase 8) ---
    ai: {
      config: () => request<any>("/api/v1/ai/config"),
      providers: () =>
        request<{ providers: Array<{ provider: string; is_cloud: boolean; capabilities: any }> }>(
          "/api/v1/ai/providers"
        ),
      setMode: (mode: string, adminToken: string) =>
        request<any>("/api/v1/ai/config/mode", {
          method: "PUT",
          headers: { "X-AI-Admin-Token": adminToken },
          body: JSON.stringify({ mode }),
        }),
      setLocalProvider: (body: any, adminToken: string) =>
        request<any>("/api/v1/ai/config/local", {
          method: "PUT",
          headers: { "X-AI-Admin-Token": adminToken },
          body: JSON.stringify(body),
        }),
      setCloudProvider: (body: any, adminToken: string) =>
        request<any>("/api/v1/ai/config/cloud", {
          method: "PUT",
          headers: { "X-AI-Admin-Token": adminToken },
          body: JSON.stringify(body),
        }),
      setCloudApproval: (body: any, adminToken: string) =>
        request<any>("/api/v1/ai/config/cloud/approval", {
          method: "PUT",
          headers: { "X-AI-Admin-Token": adminToken },
          body: JSON.stringify(body),
        }),
      setDataPolicy: (body: any, adminToken: string) =>
        request<any>("/api/v1/ai/config/cloud/policy", {
          method: "PUT",
          headers: { "X-AI-Admin-Token": adminToken },
          body: JSON.stringify(body),
        }),
      setMcp: (mcpEnabled: boolean, adminToken: string) =>
        request<any>("/api/v1/ai/config/mcp", {
          method: "PUT",
          headers: { "X-AI-Admin-Token": adminToken },
          body: JSON.stringify({ mcp_enabled: mcpEnabled }),
        }),
      testConnection: (mode: "local" | "cloud", adminToken: string) =>
        request<any>(`/api/v1/ai/config/test?mode=${mode}`, {
          method: "POST",
          headers: { "X-AI-Admin-Token": adminToken },
        }),
      analyze: (body: { analysis_type: string; finding_id?: string; campaign_id?: string }) =>
        request<any>("/api/v1/ai/analyze", { method: "POST", body: JSON.stringify(body) }),
      job: (jobId: string) => request<any>(`/api/v1/ai/jobs/${jobId}`),
      jobResult: (jobId: string) => request<any>(`/api/v1/ai/jobs/${jobId}/result`),
      audit: (limit = 50) => request<any[]>(`/api/v1/ai/audit?limit=${limit}`),
    },

    // --- MCP (Phase 8) ---
    mcp: {
      tools: () => request<any>("/api/v1/mcp/tools"),
      invoke: (tool: string, args: Record<string, any>) =>
        request<any>("/api/v1/mcp/invoke", {
          method: "POST",
          body: JSON.stringify({ tool, arguments: args }),
        }),
    },

    // --- Reporting (Phase 9) ---
    reports: {
      dashboard: () =>
        request<{ total: number; queued: number; processing: number; completed: number; failed: number; cancelled: number }>(
          "/api/v1/reports/dashboard"
        ),
      list: (params?: {
        campaign_id?: string; report_type?: string; status?: string;
        page?: number; per_page?: number;
      }) => {
        const qs = new URLSearchParams(params as Record<string, string>).toString()
        return request<{ items: any[]; meta: { total: number; page: number; per_page: number; pages: number } }>(
          `/api/v1/reports${qs ? "?" + qs : ""}`
        )
      },
      get: (id: string) => request<any>(`/api/v1/reports/${id}`),
      create: (body: {
        campaign_id?: string; report_type: string; formats: string[];
        filters?: Record<string, any>; title?: string;
        report_scope?: "campaign" | "individual_assessment" | "findings_export";
        assessment_target_id?: string;
      }) =>
        request<any>("/api/v1/reports", { method: "POST", body: JSON.stringify(body) }),
      cancel: (id: string) =>
        request<any>(`/api/v1/reports/${id}/cancel`, { method: "POST" }),
      retry: (id: string) =>
        request<any>(`/api/v1/reports/${id}/retry`, { method: "POST" }),
      preview: (id: string) => request<any>(`/api/v1/reports/${id}/preview`),
      snapshot: (id: string) => request<any>(`/api/v1/reports/${id}/snapshot`),
      formats: () => request<{ formats: Array<{ format: string; content_type: string; description: string }> }>(
        "/api/v1/reports/formats"
      ),
      templates: () => request<{ templates: Array<{ type: string; label: string; description: string }> }>(
        "/api/v1/reports/templates"
      ),
      downloadUrl: (id: string, format: string) =>
        `${API_URL}/api/v1/reports/${id}/download/${format}`,
    },

    // --- Authentication (Phase 10) ---
    auth: {
      login: async (email: string, password: string) => {
        const data = await request<{
          access_token: string; token_type: string; role: string; email: string;
          refresh_token: string | null;
        }>("/api/v1/auth/login", { method: "POST", body: JSON.stringify({ email, password }) })
        setAccessToken(data.access_token)
        return data
      },
      logout: () => {
        setAccessToken(null)
        try { request("/api/v1/auth/logout", { method: "POST" }).catch(() => {}) } catch {}
      },
      me: () => request<{ id: string; email: string; role: string; is_active: boolean }>("/api/v1/auth/me"),
      changePassword: (current_password: string, new_password: string) =>
        request<{ status: string }>("/api/v1/auth/change-password", {
          method: "POST", body: JSON.stringify({ current_password, new_password }),
        }),
      users: () => request<Array<{ id: string; email: string; role: string; is_active: boolean }>>("/api/v1/auth/users"),
      createUser: (body: { email: string; password: string; role: string; full_name?: string }) =>
        request<any>("/api/v1/auth/users", { method: "POST", body: JSON.stringify(body) }),
    },
}

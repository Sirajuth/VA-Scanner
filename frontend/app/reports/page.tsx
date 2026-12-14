"use client"

import { useCallback, useEffect, useMemo, useState } from "react"
import Link from "next/link"
import { api } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"

type ReportType = "campaign_assessment" | "technical" | "executive" | "findings_export"
type Format = "pdf" | "docx" | "csv" | "xlsx"

type Report = {
  id: string
  campaign_id: string | null
  name: string
  report_type: string
  version: number
  format: string
  formats: string[]
  status: string
  filters: Record<string, any>
  summary: Record<string, any> | null
  error_message: string | null
  created_at: string | null
  completed_at: string | null
  artifacts: Array<{ format: string; file_name: string; size_bytes: number | null }>
}

type Campaign = { id: string; name: string; status: string }

type AssessmentOption = {
  assessment_id: string
  assessment_name: string
  target: string
  status: string
  findings_count: number
  started_at: string | null
}

const REPORT_TYPES: Array<{ value: ReportType; label: string; hint: string }> = [
  { value: "campaign_assessment", label: "Campaign Assessment", hint: "Full assessment report" },
  { value: "executive", label: "Executive Summary", hint: "Management summary" },
  { value: "technical", label: "Technical Detail", hint: "Per-finding detail" },
  { value: "findings_export", label: "Finding Export", hint: "Filtered CSV/XLSX" },
]

const FORMAT_LABELS: Record<Format, string> = {
  pdf: "PDF",
  docx: "DOCX",
  csv: "CSV",
  xlsx: "XLSX",
}

// Canonical severity values (must match the backend enum, incl. informational).
const SEVERITY_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
  { value: "informational", label: "Informational" },
]

function statusBadge(status: string) {
  switch (status) {
    case "completed": return "bg-green-100 text-green-800"
    case "processing": return "bg-blue-100 text-blue-800"
    case "queued": return "bg-yellow-100 text-yellow-800"
    case "failed": return "bg-red-100 text-red-800"
    case "cancelled": return "bg-gray-100 text-gray-700"
    default: return "bg-gray-100 text-gray-700"
  }
}

function formatBytes(bytes: number | null | undefined): string {
  if (!bytes) return "-"
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

export default function ReportsPage() {
  const [dashboard, setDashboard] = useState<any>(null)
  const [reports, setReports] = useState<Report[]>([])
  const [campaigns, setCampaigns] = useState<Campaign[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)

  // Form state.
  const [campaignId, setCampaignId] = useState("")
  const [reportType, setReportType] = useState<ReportType>("campaign_assessment")
  const [formats, setFormats] = useState<Format[]>(["pdf"])
  const [severities, setSeverities] = useState<string[]>([])
  const [reportScope, setReportScope] = useState<"campaign" | "individual_assessment">("campaign")
  const [assessmentId, setAssessmentId] = useState("")
  const [assessments, setAssessments] = useState<AssessmentOption[]>([])
  const [validationError, setValidationError] = useState<string | null>(null)
  const [source, setSource] = useState("")
  const [verification, setVerification] = useState("")
  const [includeEvidence, setIncludeEvidence] = useState(false)
  const [statusFilter, setStatusFilter] = useState("")

  const loadAll = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [dash, list, camps] = await Promise.all([
        api.reports.dashboard(),
        api.reports.list({ per_page: 50 }),
        api.campaigns.list({ per_page: 100 }),
      ])
      setDashboard(dash)
      setReports(list.items)
      setCampaigns(camps.items)
    } catch (e: any) {
      setError(e.message || "Failed to load reports")
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { loadAll() }, [loadAll])

  // Individual assessments are only needed when that scope is selected. They
  // are the same records shown on the Individual Scans page (CampaignTarget
  // rows under the "Individual Assessments" container), so the id sent to the
  // backend is the validated assessment target id.
  useEffect(() => {
    if (reportScope !== "individual_assessment") return
    let cancelled = false
    api.scans.individualList()
      .then((rows: AssessmentOption[]) => { if (!cancelled) setAssessments(rows) })
      .catch((e: any) => { if (!cancelled) setError(e.message || "Failed to load individual assessments") })
    return () => { cancelled = true }
  }, [reportScope])

  const visibleReports = useMemo(() => {
    if (!statusFilter) return reports
    return reports.filter((r) => r.status === statusFilter)
  }, [reports, statusFilter])

  const toggleFormat = (f: Format) => {
    setFormats((prev) =>
      prev.includes(f) ? prev.filter((x) => x !== f) : [...prev, f]
    )
  }

  const toggleSeverity = (value: string) => {
    setSeverities((prev) =>
      prev.includes(value) ? prev.filter((s) => s !== value) : [...prev, value]
    )
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setValidationError(null)
    if (severities.length === 0) {
      setValidationError("Select at least one severity before generating a report.")
      return
    }
    if (reportScope === "individual_assessment" && !assessmentId) {
      setValidationError("Select an individual assessment before generating a report.")
      return
    }
    setCreating(true)
    try {
      const filters: Record<string, any> = {}
      filters.severity = severities
      if (source) filters.detection_source = source
      if (verification) filters.verification_status = verification
      if (includeEvidence) filters.include_evidence = true
      await api.reports.create({
        campaign_id: reportScope === "campaign" ? campaignId || undefined : undefined,
        report_type: reportType,
        formats,
        filters,
        report_scope: reportScope,
        assessment_target_id: reportScope === "individual_assessment" ? assessmentId : undefined,
      })
      await loadAll()
    } catch (e: any) {
      setError(e.message || "Failed to create report")
    } finally {
      setCreating(false)
    }
  }

  const cancel = async (id: string) => {
    try { await api.reports.cancel(id); await loadAll() } catch (e: any) { setError(e.message) }
  }
  const retry = async (id: string) => {
    try { await api.reports.retry(id); await loadAll() } catch (e: any) { setError(e.message) }
  }

  const stats = dashboard || { total: 0, queued: 0, processing: 0, completed: 0, failed: 0, cancelled: 0 }

  return (
    <DashboardShell
      title="Reports"
      description="Generate, track, and download assessment reports (PDF, DOCX, CSV, XLSX)."
    >
      {error && (
        <div className="mb-4 rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-700">
          {error}
        </div>
      )}

      {/* Dashboard stats */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
        {[
          { label: "Total", value: stats.total },
          { label: "Completed", value: stats.completed },
          { label: "Processing", value: stats.processing },
          { label: "Queued", value: stats.queued },
          { label: "Failed", value: stats.failed },
          { label: "Cancelled", value: stats.cancelled },
        ].map((c) => (
          <div key={c.label} className="rounded-lg border border-gray-200 bg-white p-4">
            <div className="text-xs font-medium text-gray-500">{c.label}</div>
            <div className="mt-1 text-2xl font-semibold text-gray-900">{c.value}</div>
          </div>
        ))}
      </div>

      {/* Create report */}
      <form onSubmit={submit} className="mt-6 rounded-lg border border-gray-200 bg-white p-5 space-y-4">
        <h3 className="text-sm font-semibold text-gray-900">Generate Report</h3>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="flex flex-col gap-1 text-sm sm:col-span-2">
            <span className="font-medium text-gray-700">Report scope</span>
            <div className="flex flex-wrap gap-2">
              {([
                { value: "campaign", label: "Campaign Assessment" },
                { value: "individual_assessment", label: "Individual Assessment" },
              ] as const).map((s) => (
                <button
                  key={s.value}
                  type="button"
                  aria-pressed={reportScope === s.value}
                  onClick={() => { setReportScope(s.value); setValidationError(null) }}
                  className={`rounded border px-3 py-1.5 text-xs font-medium transition-colors ${
                    reportScope === s.value
                      ? "border-gray-900 bg-gray-900 text-white"
                      : "border-gray-300 bg-white text-gray-700 hover:bg-gray-50"
                  }`}
                >
                  {s.label}
                </button>
              ))}
            </div>
          </div>

          {reportScope === "campaign" ? (
            <label className="flex flex-col gap-1 text-sm">
              <span className="font-medium text-gray-700">Campaign</span>
              <select
                value={campaignId}
                onChange={(e) => setCampaignId(e.target.value)}
                className="rounded border border-gray-300 px-2 py-1.5 text-sm"
              >
                <option value="">All campaigns</option>
                {campaigns.map((c) => (
                  <option key={c.id} value={c.id}>{c.name}</option>
                ))}
              </select>
            </label>
          ) : (
            <label className="flex flex-col gap-1 text-sm">
              <span className="font-medium text-gray-700">Individual assessment</span>
              <select
                value={assessmentId}
                onChange={(e) => { setAssessmentId(e.target.value); setValidationError(null) }}
                className="rounded border border-gray-300 px-2 py-1.5 text-sm"
              >
                <option value="">Select an assessment…</option>
                {assessments.map((a) => (
                  <option key={a.assessment_id} value={a.assessment_id}>
                    {a.assessment_name} ({a.target}) · {a.findings_count} findings · {a.status}
                  </option>
                ))}
              </select>
            </label>
          )}

          <label className="flex flex-col gap-1 text-sm">
            <span className="font-medium text-gray-700">Report type</span>
            <select
              value={reportType}
              onChange={(e) => setReportType(e.target.value as ReportType)}
              className="rounded border border-gray-300 px-2 py-1.5 text-sm"
            >
              {REPORT_TYPES.map((t) => (
                <option key={t.value} value={t.value}>{t.label}</option>
              ))}
            </select>
            <span className="text-xs text-gray-500">
              {REPORT_TYPES.find((t) => t.value === reportType)?.hint}
            </span>
          </label>

          <div className="flex flex-col gap-1 text-sm">
            <span className="font-medium text-gray-700">Output formats</span>
            <div className="flex flex-wrap gap-1">
              {(Object.keys(FORMAT_LABELS) as Format[]).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => toggleFormat(f)}
                  className={`rounded border px-2 py-1 text-xs font-medium transition-colors ${
                    formats.includes(f)
                      ? "border-blue-600 bg-blue-600 text-white"
                      : "border-gray-300 bg-white text-gray-700 hover:bg-gray-50"
                  }`}
                >
                  {FORMAT_LABELS[f]}
                </button>
              ))}
            </div>
          </div>

          <div className="flex flex-col gap-1 text-sm">
            <span className="font-medium text-gray-700">Severity filter</span>
            <div className="flex flex-wrap gap-3 py-1">
              {SEVERITY_OPTIONS.map((s) => (
                <label key={s.value} className="flex items-center gap-1.5 text-xs text-gray-700">
                  <input
                    type="checkbox"
                    checked={severities.includes(s.value)}
                    onChange={() => toggleSeverity(s.value)}
                    className="rounded border-gray-300"
                  />
                  {s.label}
                </label>
              ))}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <label className="flex flex-col gap-1 text-sm">
            <span className="font-medium text-gray-700">Detection source</span>
            <select
              value={source}
              onChange={(e) => setSource(e.target.value)}
              className="rounded border border-gray-300 px-2 py-1.5 text-sm"
            >
              <option value="">All sources</option>
              <option value="nmap">Nmap</option>
              <option value="nuclei">Nuclei</option>
              <option value="zap">ZAP</option>
            </select>
          </label>
          <label className="flex flex-col gap-1 text-sm">
            <span className="font-medium text-gray-700">Verification status</span>
            <select
              value={verification}
              onChange={(e) => setVerification(e.target.value)}
              className="rounded border border-gray-300 px-2 py-1.5 text-sm"
            >
              <option value="">All statuses</option>
              <option value="unverified">Unverified</option>
              <option value="confirmed">Confirmed</option>
              <option value="false_positive">False positive</option>
              <option value="accepted_risk">Accepted risk</option>
            </select>
          </label>
          <div className="flex flex-col gap-1 text-sm">
            <span className="font-medium text-gray-700">Options</span>
            <label className="flex items-center gap-2 text-xs text-gray-700">
              <input
                type="checkbox"
                checked={includeEvidence}
                onChange={(e) => setIncludeEvidence(e.target.checked)}
                className="rounded border-gray-300"
              />
              Include evidence
            </label>
          </div>
        </div>

        {validationError && (
          <div role="alert" className="rounded border border-red-200 bg-red-50 p-2 text-xs text-red-700">
            {validationError}
          </div>
        )}

        <div className="flex items-center justify-between">
          <p className="text-xs text-gray-500">
            Report generation runs asynchronously on a dedicated worker. Statistics use only the filtered snapshot.
          </p>
          <button
            type="submit"
            disabled={creating || formats.length === 0}
            className="rounded bg-gray-900 px-4 py-2 text-sm font-medium text-white hover:bg-gray-800 disabled:opacity-50"
          >
            {creating ? "Generating…" : "Generate Report"}
          </button>
        </div>
      </form>

      {/* History */}
      <div className="mt-6 rounded-lg border border-gray-200 bg-white">
        <div className="flex items-center justify-between border-b border-gray-200 px-5 py-3">
          <h3 className="text-sm font-semibold text-gray-900">Report History</h3>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded border border-gray-300 px-2 py-1 text-xs"
          >
            <option value="">All statuses</option>
            <option value="completed">Completed</option>
            <option value="processing">Processing</option>
            <option value="queued">Queued</option>
            <option value="failed">Failed</option>
            <option value="cancelled">Cancelled</option>
          </select>
        </div>
        {loading ? (
          <div className="p-8 text-center text-sm text-gray-500">Loading reports…</div>
        ) : visibleReports.length === 0 ? (
          <div className="p-8 text-center text-sm text-gray-500">No reports yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-gray-50 text-xs font-medium text-gray-600">
                <tr>
                  <th className="px-4 py-2">Report</th>
                  <th className="px-4 py-2">Type</th>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2">Formats</th>
                  <th className="px-4 py-2">Created</th>
                  <th className="px-4 py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100">
                {visibleReports.map((r) => (
                  <tr key={r.id} className="hover:bg-gray-50">
                    <td className="px-4 py-2">
                      <Link href={`/reports/${r.id}`} className="font-medium text-gray-900 hover:text-blue-600">
                        {r.name}
                      </Link>
                      <div className="text-xs text-gray-500">v{r.version}</div>
                    </td>
                    <td className="px-4 py-2 text-gray-600">{r.report_type.replace("_", " ")}</td>
                    <td className="px-4 py-2">
                      <span className={`rounded px-2 py-0.5 text-xs font-medium ${statusBadge(r.status)}`}>
                        {r.status}
                      </span>
                      {r.error_message && (
                        <div className="mt-1 max-w-xs truncate text-xs text-red-600" title={r.error_message}>
                          {r.error_message}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-2">
                      <div className="flex flex-wrap gap-1">
                        {r.formats.map((f) => {
                          const art = r.artifacts.find((a) => a.format === f)
                          return (
                            <a
                              key={f}
                              href={api.reports.downloadUrl(r.id, f)}
                              className={`rounded border px-1.5 py-0.5 text-xs font-medium ${
                                art
                                  ? "border-blue-200 bg-blue-50 text-blue-700 hover:bg-blue-100"
                                  : "border-gray-200 bg-gray-50 text-gray-400"
                              }`}
                              title={art ? `Download ${f.toUpperCase()} (${formatBytes(art.size_bytes)})` : `${f.toUpperCase()} not ready`}
                            >
                              {f.toUpperCase()}
                            </a>
                          )
                        })}
                      </div>
                    </td>
                    <td className="px-4 py-2 text-xs text-gray-500">
                      {r.created_at ? new Date(r.created_at).toLocaleString() : "-"}
                    </td>
                    <td className="px-4 py-2 text-right">
                      <div className="flex justify-end gap-1">
                        <Link
                          href={`/reports/${r.id}`}
                          className="rounded border border-gray-300 px-2 py-1 text-xs text-gray-700 hover:bg-gray-100"
                        >
                          View
                        </Link>
                        {(r.status === "queued" || r.status === "processing") && (
                          <button
                            onClick={() => cancel(r.id)}
                            className="rounded border border-red-200 bg-red-50 px-2 py-1 text-xs text-red-700 hover:bg-red-100"
                          >
                            Cancel
                          </button>
                        )}
                        {(r.status === "failed" || r.status === "cancelled") && (
                          <button
                            onClick={() => retry(r.id)}
                            className="rounded border border-blue-200 bg-blue-50 px-2 py-1 text-xs text-blue-700 hover:bg-blue-100"
                          >
                            Retry
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </DashboardShell>
  )
}
"use client"

import { useCallback, useEffect, useState } from "react"
import Link from "next/link"
import { api } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"
import BackButton from "@/components/BackButton"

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
  snapshot_meta: Record<string, any> | null
  summary: Record<string, any> | null
  error_message: string | null
  created_at: string | null
  started_at: string | null
  completed_at: string | null
  cancel_requested: boolean
  retry_count: number
  artifacts: Array<{ format: string; file_name: string; content_type: string; size_bytes: number | null; checksum: string | null }>
}

type Preview = {
  report_id: string
  generated_at: string | null
  report_type: string
  campaign: Record<string, any> | null
  statistics: Record<string, any>
  severity_counts: Record<string, number>
  targets: Array<{ id: string; title: string; target: string; status: string; finding_count: number }>
  findings: Array<{
    id: string; title: string; severity: string; detection_source: string;
    verification_status: string; cvss_score: number | null; cve_id: string | null;
    affected_asset: string | null; port: number | null;
  }>
  findings_total: number
  truncated: boolean
}

const SEVERITY_BADGE: Record<string, string> = {
  critical: "bg-red-100 text-red-800",
  high: "bg-orange-100 text-orange-800",
  medium: "bg-yellow-100 text-yellow-800",
  low: "bg-blue-100 text-blue-800",
  informational: "bg-gray-100 text-gray-700",
}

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

function targetBadge(status: string) {
  switch (status) {
    case "completed": return "bg-green-100 text-green-800"
    case "running": return "bg-blue-100 text-blue-800"
    case "queued": case "pending": return "bg-yellow-100 text-yellow-800"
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

export default function ReportDetailPage({ params }: { params: { id: string } }) {
  const [report, setReport] = useState<Report | null>(null)
  const [preview, setPreview] = useState<Preview | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [acting, setActing] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const r = await api.reports.get(params.id)
      setReport(r)
      if (r.status === "completed") {
        try { setPreview(await api.reports.preview(params.id)) } catch { setPreview(null) }
      } else {
        setPreview(null)
      }
    } catch (e: any) {
      setError(e.message || "Failed to load report")
    } finally {
      setLoading(false)
    }
  }, [params.id])

  useEffect(() => { load() }, [load])

  // Poll while queued/processing.
  useEffect(() => {
    if (report && (report.status === "queued" || report.status === "processing")) {
      const t = setTimeout(load, 3000)
      return () => clearTimeout(t)
    }
  }, [report, load])

  const cancel = async () => {
    setActing(true)
    try { await api.reports.cancel(params.id); await load() } catch (e: any) { setError(e.message) } finally { setActing(false) }
  }
  const retry = async () => {
    setActing(true)
    try { await api.reports.retry(params.id); await load() } catch (e: any) { setError(e.message) } finally { setActing(false) }
  }

  const stat = report?.summary
  const sev = preview?.severity_counts || {}

  return (
    <DashboardShell title={report ? report.name : "Report"} description="Report detail, summary, and downloads.">
      <div className="mb-4">
        <Link href="/reports" className="text-sm text-blue-600 hover:underline">&larr; Back to Reports</Link>
      </div>

      {error && (
        <div className="mb-4 rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-700">{error}</div>
      )}

      {loading ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">Loading report…</div>
      ) : !report ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">Report not found.</div>
      ) : (
        <div className="space-y-6">
          <BackButton fallbackHref="/reports" />
          {/* Metadata */}
          <div className="rounded-lg border border-gray-200 bg-white p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-lg font-semibold text-gray-900">{report.name}</h3>
                <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-gray-500">
                  <span className={`rounded px-2 py-0.5 font-medium ${statusBadge(report.status)}`}>{report.status}</span>
                  <span>v{report.version}</span>
                  <span>· {report.report_type.replace("_", " ")}</span>
                  {report.created_at && <span>· Created {new Date(report.created_at).toLocaleString()}</span>}
                  {report.completed_at && <span>· Completed {new Date(report.completed_at).toLocaleString()}</span>}
                </div>
              </div>
              <div className="flex gap-2">
                {(report.status === "queued" || report.status === "processing") && (
                  <button onClick={cancel} disabled={acting} className="rounded border border-red-200 bg-red-50 px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-100 disabled:opacity-50">
                    Cancel
                  </button>
                )}
                {(report.status === "failed" || report.status === "cancelled") && (
                  <button onClick={retry} disabled={acting} className="rounded border border-blue-200 bg-blue-50 px-3 py-1.5 text-xs font-medium text-blue-700 hover:bg-blue-100 disabled:opacity-50">
                    Retry
                  </button>
                )}
                <button onClick={load} className="rounded border border-gray-300 px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-100">
                  Refresh
                </button>
              </div>
            </div>
            {report.error_message && (
              <div className="mt-3 rounded border border-red-200 bg-red-50 p-2 text-xs text-red-700">{report.error_message}</div>
            )}
            {(report.status === "queued" || report.status === "processing") && (
              <p className="mt-3 text-xs text-gray-500">This report is generating on the dedicated reports worker. This page refreshes automatically.</p>
            )}
          </div>

          {/* Filters + snapshot */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-lg border border-gray-200 bg-white p-5">
              <h4 className="text-sm font-semibold text-gray-900">Selected Filters</h4>
              <dl className="mt-2 space-y-1 text-xs">
                {Object.keys(report.filters || {}).length === 0 ? (
                  <dt className="text-gray-500">No filters applied (full scope).</dt>
                ) : (
                  Object.entries(report.filters).map(([k, v]) => (
                    <div key={k} className="flex gap-2">
                      <dt className="w-40 shrink-0 font-medium text-gray-700">{k.replace(/_/g, " ")}</dt>
                      <dd className="text-gray-600">{String(v)}</dd>
                    </div>
                  ))
                )}
              </dl>
            </div>
            <div className="rounded-lg border border-gray-200 bg-white p-5">
              <h4 className="text-sm font-semibold text-gray-900">Snapshot</h4>
              <dl className="mt-2 space-y-1 text-xs">
                <div className="flex gap-2"><dt className="w-40 shrink-0 font-medium text-gray-700">Generated at</dt><dd className="text-gray-600">{report.snapshot_meta?.generated_at || "-"}</dd></div>
                <div className="flex gap-2"><dt className="w-40 shrink-0 font-medium text-gray-700">Findings in snapshot</dt><dd className="text-gray-600">{report.snapshot_meta?.finding_count ?? "-"}</dd></div>
                <div className="flex gap-2"><dt className="w-40 shrink-0 font-medium text-gray-700">Targets</dt><dd className="text-gray-600">{report.snapshot_meta?.target_count ?? "-"}</dd></div>
                <div className="flex gap-2"><dt className="w-40 shrink-0 font-medium text-gray-700">Checksum (SHA-256)</dt><dd className="break-all text-gray-600">{report.snapshot_meta?.checksum || "-"}</dd></div>
                <div className="flex gap-2"><dt className="w-40 shrink-0 font-medium text-gray-700">Truncated</dt><dd className="text-gray-600">{report.snapshot_meta?.truncated ? "Yes" : "No"}</dd></div>
              </dl>
            </div>
          </div>

          {/* Summary statistics */}
          {stat && (
            <div className="rounded-lg border border-gray-200 bg-white p-5">
              <h4 className="text-sm font-semibold text-gray-900">Summary Statistics</h4>
              <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded border border-gray-100 bg-gray-50 p-3"><div className="text-xs text-gray-500">Total findings</div><div className="text-xl font-semibold text-gray-900">{stat.total_findings}</div></div>
                <div className="rounded border border-gray-100 bg-gray-50 p-3"><div className="text-xs text-gray-500">Actionable</div><div className="text-xl font-semibold text-gray-900">{stat.actionable_findings}</div></div>
                <div className="rounded border border-gray-100 bg-gray-50 p-3"><div className="text-xs text-gray-500">Sources</div><div className="text-xl font-semibold text-gray-900">{Object.keys(stat.by_detection_source || {}).length}</div></div>
                <div className="rounded border border-gray-100 bg-gray-50 p-3"><div className="text-xs text-gray-500">Assets affected</div><div className="text-xl font-semibold text-gray-900">{Object.keys(stat.by_asset || {}).length}</div></div>
              </div>
            </div>
          )}

          {/* Available exports */}
          <div className="rounded-lg border border-gray-200 bg-white p-5">
            <h4 className="text-sm font-semibold text-gray-900">Available Exports</h4>
            <div className="mt-3 flex flex-wrap gap-2">
              {report.formats.map((f) => {
                const art = report.artifacts.find((a) => a.format === f)
                return (
                  <a
                    key={f}
                    href={api.reports.downloadUrl(report.id, f)}
                    className={`rounded border px-3 py-2 text-xs font-medium ${art ? "border-blue-200 bg-blue-50 text-blue-700 hover:bg-blue-100" : "border-gray-200 bg-gray-50 text-gray-400"}`}
                    title={art ? `${f.toUpperCase()} · ${formatBytes(art.size_bytes)}` : "Not ready"}
                  >
                    <div>{f.toUpperCase()}</div>
                    <div className="text-[10px] text-gray-500">{art ? formatBytes(art.size_bytes) : "pending"}</div>
                  </a>
                )
              })}
            </div>
          </div>

          {/* Preview */}
          {preview && (
            <div className="space-y-4 rounded-lg border border-gray-200 bg-white p-5">
              <div className="flex items-center justify-between">
                <h4 className="text-sm font-semibold text-gray-900">Report Preview</h4>
                {preview.truncated && <span className="text-xs text-gray-500">Showing first {preview.findings.length} of {preview.findings_total} findings</span>}
              </div>

              {/* Severity chart */}
              <div>
                <h5 className="text-xs font-medium text-gray-600">Severity Distribution</h5>
                <div className="mt-2 flex h-4 w-full overflow-hidden rounded">
                  {["critical", "high", "medium", "low", "informational"].map((s) => {
                    const c = sev[s] || 0
                    const total = Object.values(sev).reduce((a: number, b: any) => a + Number(b), 0) || 1
                    const bg: Record<string, string> = { critical: "bg-red-700", high: "bg-orange-600", medium: "bg-yellow-500", low: "bg-blue-600", informational: "bg-gray-400" }
                    return c > 0 ? <div key={s} className={bg[s]} style={{ width: `${(c / total) * 100}%` }} title={`${s}: ${c}`} /> : null
                  })}
                </div>
                <div className="mt-2 flex flex-wrap gap-1">
                  {["critical", "high", "medium", "low", "informational"].map((s) => (
                    <span key={s} className={`rounded px-2 py-0.5 text-xs font-medium ${SEVERITY_BADGE[s]}`}>{s}: {sev[s] || 0}</span>
                  ))}
                </div>
              </div>

              {/* Targets */}
              {preview.targets.length > 0 && (
                <div>
                  <h5 className="text-xs font-medium text-gray-600">Targets ({preview.targets.length})</h5>
                  <div className="mt-2 overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-gray-50 text-gray-600">
                        <tr><th className="px-3 py-1.5">Target</th><th className="px-3 py-1.5">Address</th><th className="px-3 py-1.5">Status</th><th className="px-3 py-1.5">Findings</th></tr>
                      </thead>
                      <tbody className="divide-y divide-gray-100">
                        {preview.targets.map((t) => (
                          <tr key={t.id}>
                            <td className="px-3 py-1.5 font-medium text-gray-900">{t.title}</td>
                            <td className="px-3 py-1.5 text-gray-600">{t.target}</td>
                            <td className="px-3 py-1.5"><span className={`rounded px-1.5 py-0.5 font-medium ${targetBadge(t.status)}`}>{t.status}</span></td>
                            <td className="px-3 py-1.5 text-gray-700">{t.finding_count}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Findings */}
              {preview.findings.length > 0 && (
                <div>
                  <h5 className="text-xs font-medium text-gray-600">Findings (preview)</h5>
                  <div className="mt-2 overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-gray-50 text-gray-600">
                        <tr><th className="px-3 py-1.5">Title</th><th className="px-3 py-1.5">Severity</th><th className="px-3 py-1.5">CVSS</th><th className="px-3 py-1.5">CVE</th><th className="px-3 py-1.5">Asset</th><th className="px-3 py-1.5">Port</th><th className="px-3 py-1.5">Source</th></tr>
                      </thead>
                      <tbody className="divide-y divide-gray-100">
                        {preview.findings.map((f) => (
                          <tr key={f.id}>
                            <td className="px-3 py-1.5 font-medium text-gray-900">{f.title}</td>
                            <td className="px-3 py-1.5"><span className={`rounded px-1.5 py-0.5 font-medium ${SEVERITY_BADGE[f.severity] || "bg-gray-100 text-gray-700"}`}>{f.severity}</span></td>
                            <td className="px-3 py-1.5 text-gray-700">{f.cvss_score ?? "-"}</td>
                            <td className="px-3 py-1.5 text-gray-700">{f.cve_id || "-"}</td>
                            <td className="px-3 py-1.5 text-gray-700">{f.affected_asset || "-"}</td>
                            <td className="px-3 py-1.5 text-gray-700">{f.port ?? "-"}</td>
                            <td className="px-3 py-1.5 text-gray-600">{f.detection_source}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </DashboardShell>
  )
}
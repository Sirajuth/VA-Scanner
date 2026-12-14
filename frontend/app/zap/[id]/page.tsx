"use client"

import Link from "next/link"
import { useCallback, useEffect, useState } from "react"
import DashboardShell from "@/components/DashboardShell"
import BackButton from "@/components/BackButton"
import Modal from "@/components/Modal"
import { useToast } from "@/components/Toast"
import { api, getErrorMessage } from "@/app/api"

type ScanJob = {
  id: string
  scanner_type: string
  profile: string
  status: string
  progress_state: string
  scanner_version: string | null
  created_at: string
  started_at: string | null
  completed_at: string | null
  error_message: string | null
}

type Finding = {
  id: string
  title: string
  description: string | null
  severity: string
  cvss_score: number | null
  cve_id: string | null
  cwe_id: string | null
  affected_asset: string | null
  url: string | null
  parameter: string | null
  evidence: string | null
  remediation: string | null
  verification_status: string
}

type Artifact = {
  id: string
  kind: string
  file_name: string | null
  checksum: string | null
  size_bytes: number | null
  truncated: boolean
}

const SEVERITY_COLORS: Record<string, string> = {
  high: "bg-orange-100 text-orange-800 border-orange-300",
  medium: "bg-yellow-100 text-yellow-800 border-yellow-300",
  low: "bg-blue-100 text-blue-800 border-blue-300",
  informational: "bg-gray-100 text-gray-700 border-gray-300",
  critical: "bg-red-100 text-red-800 border-red-300",
}

const STATUS_COLORS: Record<string, string> = {
  pending: "bg-gray-100 text-gray-700",
  queued: "bg-blue-100 text-blue-700",
  running: "bg-yellow-100 text-yellow-700",
  completed: "bg-green-100 text-green-700",
  failed: "bg-red-100 text-red-700",
  cancelled: "bg-purple-100 text-purple-700",
}

function formatDate(iso: string | null): string {
  return iso ? new Date(iso).toLocaleString() : "—"
}

export default function ZapScanDetailPage({ params }: { params: { id: string } }) {
  const [results, setResults] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [cancelling, setCancelling] = useState(false)
  const [confirmCancel, setConfirmCancel] = useState(false)
  const [cancelError, setCancelError] = useState<string | null>(null)
  const [severityFilter, setSeverityFilter] = useState("")
  const toast = useToast()

  const load = useCallback(async () => {
    try {
      const data = await api.zap.results(params.id)
      setResults(data)
      setError(null)
    } catch (e) {
      setError(getErrorMessage(e, "Failed to load ZAP scan results."))
    } finally {
      setLoading(false)
    }
  }, [params.id])

  useEffect(() => {
    load()
    const interval = setInterval(load, 8000)
    return () => clearInterval(interval)
  }, [load])

  const cancel = async () => {
    setConfirmCancel(false)
    setCancelling(true)
    setCancelError(null)
    try {
      await api.scans.cancel(params.id)
      toast.success("Cancellation requested. Partial results and alerts are preserved.")
      await load()
    } catch (e) {
      setCancelError(getErrorMessage(e, "Could not cancel the scan."))
    } finally {
      setCancelling(false)
    }
  }

  const retry = async () => {
    try {
      await api.scans.retry(params.id)
      toast.success("Retry scheduled.")
      await load()
    } catch (e) {
      toast.error(getErrorMessage(e, "Could not schedule a retry."))
    }
  }

  if (loading) {
    return (
      <DashboardShell title="ZAP Scan" description="Loading…">
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">
          Loading scan results…
        </div>
      </DashboardShell>
    )
  }

  if (error && !results) {
    return (
      <DashboardShell title="ZAP Scan" description="">
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">
          {error}
        </div>
        <Link href="/zap" className="mt-4 inline-block text-sm text-blue-600 underline">
          Back to ZAP scans
        </Link>
      </DashboardShell>
    )
  }

  const job: ScanJob = results?.scan_job
  const summary: any = results?.summary || {}
  const findings: Finding[] = results?.findings || []
  const artifacts: Artifact[] = results?.artifacts || []
  const execution: any = results?.execution || {}
  const active = ["pending", "queued", "running"].includes(job?.status)
  const canRetry = job?.status === "failed"
  const canCancel = active

  const severityCounts = findings.reduce<Record<string, number>>((acc, f) => {
    acc[f.severity] = (acc[f.severity] || 0) + 1
    return acc
  }, {})

  const filteredFindings = severityFilter
    ? findings.filter((f) => f.severity === severityFilter)
    : findings

  return (
    <DashboardShell
      title={`ZAP Scan · ${job?.profile || ""}`}
      description={`Job ${job?.id} · ${job?.status}`}
    >
      <div className="space-y-6">
        <BackButton fallbackHref="/zap" />
        {error && (
          <div className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">
            {error}
          </div>
        )}

        <div className="flex flex-wrap items-center gap-3">
          <span
            className={`rounded px-2 py-0.5 text-xs font-medium ${
              STATUS_COLORS[job?.status] || "bg-gray-100"
            }`}
          >
            {job?.status}
          </span>
          {execution?.scan_mode && (
            <span
              className={`rounded px-2 py-0.5 text-xs font-medium ${
                execution.scan_mode === "active"
                  ? "bg-red-100 text-red-700"
                  : "bg-green-100 text-green-700"
              }`}
              title={execution?.scan_mode_description || undefined}
            >
              {execution.scan_mode === "active"
                ? "active (attack)"
                : "passive (crawl + analysis)"}
            </span>
          )}
          {canCancel && (
            <button
              onClick={() => { setCancelError(null); setConfirmCancel(true) }}
              disabled={cancelling}
              className="rounded bg-red-600 px-4 py-1.5 text-sm text-white hover:bg-red-700 disabled:opacity-50"
            >
              {cancelling ? "Cancelling…" : "Cancel Scan"}
            </button>
          )}
          {canRetry && (
            <button
              onClick={retry}
              className="rounded bg-blue-600 px-4 py-1.5 text-sm text-white hover:bg-blue-700"
            >
              Retry
            </button>
          )}
          <Link href="/zap" className="text-sm text-blue-600 underline">
            Back to ZAP scans
          </Link>
        </div>

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <StatCard label="Status" value={job?.status || "—"} />
          <StatCard label="URLs discovered" value={summary.urls_discovered ?? 0} />
          <StatCard label="Alerts" value={summary.alerts ?? 0} />
          <StatCard
            label="Findings"
            value={`${summary.findings_created ?? 0} created · ${summary.findings_deduplicated ?? 0} dedup`}
          />
          {(summary.self_warnings ?? 0) > 0 && (
            <StatCard
              label="Scanner warnings"
              value={`${summary.self_warnings} (ZAP itself, not the target)`}
            />
          )}
        </div>

        {(summary.crawl || summary.passive || summary.active) && (
          <div className="grid gap-4 sm:grid-cols-3">
            {summary.crawl && (
              <StatCard
                label="Crawl"
                value={`${summary.crawl.urls_discovered ?? 0} URLs · spider ${
                  summary.crawl.spider_completed ? "done" : summary.crawl.spider_started ? "partial" : "n/a"
                }${summary.crawl.ajax_requested ? ` · AJAX ${summary.crawl.ajax_urls ?? 0}` : ""}`}
              />
            )}
            {summary.passive && (
              <StatCard
                label="Passive analysis"
                value={summary.passive.completed ? "completed" : "incomplete"}
              />
            )}
            {summary.active && (
              <StatCard
                label="Active scan"
                value={summary.active.requested ? summary.active.status : "not requested"}
              />
            )}
          </div>
        )}

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <StatCard label="Target" value={execution?.target || "—"} />
          <StatCard label="ZAP version" value={job?.scanner_version || "—"} />
          <StatCard label="Duration" value={`${summary.duration_seconds ?? 0}s`} />
          <StatCard label="Active scan" value={execution?.enable_active_scan ? "Yes" : "No"} />
        </div>

        <section className="rounded-lg border border-gray-200 bg-white p-4">
          <h3 className="mb-3 text-sm font-semibold text-gray-900">
            Alerts by severity
          </h3>
          <div className="flex flex-wrap gap-2">
            {Object.entries(severityCounts).length === 0 ? (
              <span className="text-sm text-gray-500">No alerts.</span>
            ) : (
              Object.entries(severityCounts).map(([sev, count]) => (
                <button
                  key={sev}
                  onClick={() => setSeverityFilter(severityFilter === sev ? "" : sev)}
                  className={`rounded border px-3 py-1 text-xs font-medium ${
                    SEVERITY_COLORS[sev] || "bg-gray-100 text-gray-700 border-gray-300"
                  } ${severityFilter === sev ? "ring-2 ring-gray-900" : ""}`}
                >
                  {sev}: {count}
                </button>
              ))
            )}
          </div>
        </section>

        <section className="rounded-lg border border-gray-200 bg-white">
          <h3 className="border-b border-gray-200 p-4 text-sm font-semibold text-gray-900">
            Findings ({filteredFindings.length}
            {severityFilter ? ` of ${findings.length}` : ""})
          </h3>
          {filteredFindings.length === 0 ? (
            <p className="p-4 text-sm text-gray-500">
              No alerts recorded for this scan.
            </p>
          ) : (
            <ul className="divide-y divide-gray-100">
              {filteredFindings.map((f) => (
                <li key={f.id} className="p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded border px-2 py-0.5 text-xs font-medium ${
                        SEVERITY_COLORS[f.severity] ||
                        "bg-gray-100 text-gray-700 border-gray-300"
                      }`}
                    >
                      {f.severity}
                    </span>
                    <span className="font-medium text-gray-900">{f.title}</span>
                    {f.cwe_id && (
                      <span className="rounded bg-gray-100 px-2 py-0.5 font-mono text-xs text-gray-700">
                        {f.cwe_id}
                      </span>
                    )}
                    <span className="ml-auto text-xs text-gray-500">
                      {f.verification_status}
                    </span>
                  </div>
                  {f.url && (
                    <div className="mt-1 break-all font-mono text-xs text-blue-700">
                      {f.url}
                    </div>
                  )}
                  {f.parameter && (
                    <div className="mt-1 text-xs text-gray-600">
                      Parameter: <span className="font-mono">{f.parameter}</span>
                    </div>
                  )}
                  {f.description && (
                    <p className="mt-1 text-sm text-gray-600">{f.description}</p>
                  )}
                  {f.evidence && (
                    <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap rounded bg-gray-50 p-2 text-xs text-gray-700">
                      {f.evidence}
                    </pre>
                  )}
                  {f.remediation && (
                    <p className="mt-2 text-sm text-green-700">
                      <span className="font-medium">Remediation: </span>
                      {f.remediation}
                    </p>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="rounded-lg border border-gray-200 bg-white p-4">
          <h3 className="mb-3 text-sm font-semibold text-gray-900">Artifacts</h3>
          {artifacts.length === 0 ? (
            <p className="text-sm text-gray-500">No artifacts recorded.</p>
          ) : (
            <ul className="space-y-2">
              {artifacts.map((a) => (
                <li key={a.id} className="text-sm">
                  <a
                    href={api.zap.artifactUrl(params.id, a.id)}
                    target="_blank"
                    rel="noreferrer"
                    className="font-mono text-blue-600 hover:underline"
                  >
                    {a.file_name || a.kind}
                  </a>
                  <span className="ml-2 text-xs text-gray-500">
                    {a.kind} · {a.size_bytes ?? 0} bytes
                    {a.truncated ? " · truncated" : ""}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <Modal
        open={confirmCancel}
        title="Cancel this scan?"
        description="The ZAP scan will be stopped gracefully and partial results and alerts are preserved. This cannot be undone."
        confirmLabel="Cancel scan"
        danger
        busy={cancelling}
        error={cancelError}
        onConfirm={cancel}
        onClose={() => { if (!cancelling) { setConfirmCancel(false); setCancelError(null) } }}
      />
    </DashboardShell>
  )
}

function StatCard({ label, value }: { label: string; value: any }) {
  return (
    <div className="rounded-lg border border-gray-200 bg-white p-3">
      <div className="text-xs font-medium text-gray-500">{label}</div>
      <div className="mt-1 break-words text-sm font-semibold text-gray-900">{value}</div>
    </div>
  )
}

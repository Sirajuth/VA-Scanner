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
  campaign_target_id: string
  scanner_type: string
  scanner_label: string | null
  profile: string
  status: string
  progress_state: string
  display_name: string | null
  assessment_name: string | null
  campaign_id: string | null
  campaign_name: string | null
  target: string | null
  started_at: string | null
  completed_at: string | null
  error_message: string | null
}

type Finding = {
  id: string
  title: string
  description: string | null
  severity: string
  cve_id: string | null
  cwe_id: string | null
  affected_asset: string | null
  url: string | null
  evidence: string | null
  remediation: string | null
  verification_status: string
}

const STATUS_COLORS: Record<string, string> = {
  pending: "bg-gray-100 text-gray-700",
  queued: "bg-blue-100 text-blue-700",
  running: "bg-yellow-100 text-yellow-700",
  completed: "bg-green-100 text-green-700",
  failed: "bg-red-100 text-red-700",
  cancelled: "bg-purple-100 text-purple-700",
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: "bg-red-100 text-red-800",
  high: "bg-orange-100 text-orange-800",
  medium: "bg-yellow-100 text-yellow-800",
  low: "bg-blue-100 text-blue-800",
  informational: "bg-gray-100 text-gray-700",
}

function formatDate(iso: string | null): string {
  return iso ? new Date(iso).toLocaleString() : "—"
}

export default function AssessmentDetailPage({
  params,
}: {
  params: { id: string }
}) {
  const [job, setJob] = useState<ScanJob | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [cancelling, setCancelling] = useState(false)
  const [confirmCancel, setConfirmCancel] = useState(false)
  const [cancelError, setCancelError] = useState<string | null>(null)
  const toast = useToast()

  const load = useCallback(async () => {
    try {
      const j = (await api.scans.get(params.id)) as ScanJob
      setJob(j)
      setError(null)
      if (j.status === "completed") {
        try {
          const res = await loadResults(j)
          setFindings(res)
        } catch {
          setFindings([])
        }
      }
    } catch (e) {
      setError(getErrorMessage(e, "Failed to load assessment."))
    } finally {
      setLoading(false)
    }
  }, [params.id])

  useEffect(() => {
    load()
    const interval = setInterval(load, 5000)
    return () => clearInterval(interval)
  }, [load])

  const cancel = async () => {
    if (!job) return
    setConfirmCancel(false)
    setCancelling(true)
    setCancelError(null)
    try {
      await api.scans.cancel(job.id)
      toast.success("Cancellation requested. The scan stops gracefully.")
      await load()
    } catch (e) {
      setCancelError(getErrorMessage(e, "Could not cancel the assessment."))
    } finally {
      setCancelling(false)
    }
  }

  if (loading) {
    return <DashboardShell title="Assessment" description="Loading…" />
  }
  if (!job) {
    return (
      <DashboardShell title="Assessment" description="">
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">
          {error || "Assessment not found."}
        </div>
      </DashboardShell>
    )
  }

  const title = job.display_name || `Assessment · ${job.scanner_type}`
  const active = ["pending", "queued", "running"].includes(job.status)

  return (
    <DashboardShell
      title={title}
      description={`${job.scanner_label || job.scanner_type} · ${job.target || "—"} · profile ${job.profile}`}
    >
      <div className="space-y-6">
        <BackButton fallbackHref="/queue" />
        {error && (
          <div className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">{error}</div>
        )}

        <div className="rounded-lg border border-gray-200 bg-white p-4">
          <div className="mb-3 flex flex-wrap items-center gap-3">
            <span className={`rounded px-2 py-0.5 text-xs font-medium ${STATUS_COLORS[job.status] || "bg-gray-100"}`}>
              {job.status}
            </span>
            <span className="text-sm text-gray-600">{job.progress_state}</span>
            {job.campaign_name && (
              <Link href={`/campaigns/${job.campaign_id}`} className="text-sm text-blue-600 underline">
                {job.campaign_name}
              </Link>
            )}
          </div>
          <div className="grid grid-cols-2 gap-3 text-sm sm:grid-cols-4">
            <div><span className="text-gray-500">Started:</span> {formatDate(job.started_at)}</div>
            <div><span className="text-gray-500">Completed:</span> {formatDate(job.completed_at)}</div>
            <div><span className="text-gray-500">Findings:</span> {findings.length}</div>
          </div>
          {job.error_message && (
            <div className="mt-3 rounded border border-red-200 bg-red-50 p-3 text-xs text-red-700">
              <span className="font-medium">Scan failed.</span>{" "}
              {safeScanError(job.error_message)}
            </div>
          )}
        </div>

        <div className="flex flex-wrap gap-3">
          {active && (
            <button
              onClick={() => { setCancelError(null); setConfirmCancel(true) }}
              disabled={cancelling}
              className="rounded-md bg-red-600 px-4 py-2 text-sm font-medium text-white hover:bg-red-700 disabled:opacity-50"
            >
              {cancelling ? "Cancelling…" : "Cancel assessment"}
            </button>
          )}
          <Link href="/assessment/new" className="rounded-md border border-gray-300 bg-white px-4 py-2 text-sm text-gray-700 hover:bg-gray-50">
            New assessment
          </Link>
        </div>

        <div className="rounded-lg border border-gray-200 bg-white">
          <div className="border-b border-gray-200 bg-gray-50 px-4 py-3 text-sm font-medium text-gray-700">
            Findings ({findings.length})
          </div>
          {findings.length === 0 ? (
            <p className="p-6 text-center text-sm text-gray-500">
              {job.status === "completed"
                ? "No security findings for this assessment."
                : "Findings appear here once the assessment completes."}
            </p>
          ) : (
            <div className="divide-y divide-gray-100">
              {findings.map((f) => (
                <div key={f.id} className="p-4">
                  <div className="mb-2 flex flex-wrap items-center gap-2">
                    <span className={`rounded px-2 py-0.5 text-xs font-bold uppercase ${SEVERITY_COLORS[f.severity] || "bg-gray-100 text-gray-700"}`}>
                      {f.severity}
                    </span>
                    <span className="font-medium text-gray-900">{f.title}</span>
                    <span className="rounded bg-blue-50 px-2 py-0.5 text-xs text-blue-700">{f.verification_status}</span>
                  </div>
                  <div className="mb-2 text-xs text-gray-600">
                    {f.affected_asset}{f.url ? ` · ${f.url}` : ""}
                  </div>
                  {f.description && <p className="mb-2 text-sm text-gray-700">{f.description}</p>}
                  {(f.cve_id || f.cwe_id) && (
                    <div className="mb-2 flex flex-wrap gap-2 text-xs">
                      {f.cve_id && <span className="rounded bg-red-50 px-2 py-0.5 font-mono text-red-700">{f.cve_id}</span>}
                      {f.cwe_id && <span className="rounded bg-purple-50 px-2 py-0.5 font-mono text-purple-700">{f.cwe_id}</span>}
                    </div>
                  )}
                  {f.remediation && (
                    <p className="text-xs text-gray-600"><span className="font-medium">Remediation:</span> {f.remediation}</p>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <Modal
        open={confirmCancel}
        title="Cancel this assessment?"
        description="The queued or running scanner job will be cancelled gracefully and partial results are preserved. This cannot be undone."
        confirmLabel="Cancel assessment"
        danger
        busy={cancelling}
        error={cancelError}
        onConfirm={cancel}
        onClose={() => { if (!cancelling) { setConfirmCancel(false); setCancelError(null) } }}
      />
    </DashboardShell>
  )
}

/** Reduce stored scanner diagnostics to a short, user-safe explanation. */
function safeScanError(raw: string): string {
  const text = raw.trim()
  if (!text) return "The scanner did not return a reason."
  if (/traceback|exception|sqlalchemy|stack trace|\/app\/|\/tmp\/|redis:\/\/|celery|psycopg|connection refused|timeout/i.test(text)) {
    return "The scanner reported an internal error while running. Check the application logs for details."
  }
  return text.length > 240 ? `${text.slice(0, 240)}…` : text
}

async function loadResults(job: ScanJob): Promise<Finding[]> {
  const scanner = job.scanner_type
  if (scanner === "nmap") {
    const res = await api.nmap.results(job.id)
    return (res.findings || []) as Finding[]
  }
  if (scanner === "nuclei") {
    return (await api.nuclei.findings(job.id)) as Finding[]
  }
  if (scanner === "zap") {
    const res = await api.zap.results(job.id)
    return (res.findings || []) as Finding[]
  }
  return []
}
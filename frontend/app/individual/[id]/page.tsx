"use client"

import Link from "next/link"
import { useCallback, useEffect, useState } from "react"
import { api, getErrorMessage } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"
import BackButton from "@/components/BackButton"
import IndividualAssessmentDialogs from "@/components/IndividualAssessmentDialogs"
import Modal from "@/components/Modal"
import { useToast } from "@/components/Toast"

type ScannerProgress = {
  scanner_type: string
  scanner_label: string
  job_id: string
  status: string
  progress_state: string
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

type Assessment = {
  assessment_id: string
  assessment_name: string
  target_name: string
  target: string
  target_type: string
  status: string
  started_at: string | null
  completed_at: string | null
  elapsed_seconds: number | null
  progress_percent: number
  finished_jobs: number
  total_jobs: number
  findings_count: number
  scanners: ScannerProgress[]
  can_cancel: boolean
  archived_at: string | null
  archive_reason: string | null
  has_active_scan: boolean
  can_edit: boolean
  can_rerun: boolean
  can_archive: boolean
  saved_profile: string
  findings: Finding[]
}

const STATUS_STYLES: Record<string, string> = {
  pending: "bg-gray-100 text-gray-700",
  queued: "bg-blue-100 text-blue-700",
  running: "bg-yellow-100 text-yellow-700",
  completed: "bg-green-100 text-green-700",
  failed: "bg-red-100 text-red-700",
  cancelled: "bg-purple-100 text-purple-700",
}

const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-red-100 text-red-800",
  high: "bg-orange-100 text-orange-800",
  medium: "bg-yellow-100 text-yellow-800",
  low: "bg-blue-100 text-blue-800",
  informational: "bg-gray-100 text-gray-700",
}

function formatElapsed(seconds: number | null): string {
  if (seconds == null) return "—"
  if (seconds < 60) return `${seconds}s`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}m ${seconds % 60}s`
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`
}

export default function IndividualAssessmentDetailPage({ params }: { params: { id: string } }) {
  const toast = useToast()
  const [assessment, setAssessment] = useState<Assessment | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [cancelOpen, setCancelOpen] = useState(false)
  const [cancelBusy, setCancelBusy] = useState(false)
  const [cancelError, setCancelError] = useState<string | null>(null)
  const [reportBusy, setReportBusy] = useState(false)
  const [actionMode, setActionMode] = useState<"edit" | "run" | "archive" | null>(null)

  const load = useCallback(async () => {
    try {
      setAssessment(await api.scans.individualGet(params.id))
      setError(null)
    } catch (e) {
      setError(getErrorMessage(e, "Failed to load the assessment."))
    } finally {
      setLoading(false)
    }
  }, [params.id])

  useEffect(() => {
    load()
    const interval = setInterval(load, 5000)
    return () => clearInterval(interval)
  }, [load])

  const confirmCancel = async () => {
    setCancelBusy(true)
    setCancelError(null)
    try {
      await api.scans.individualCancel(params.id)
      toast.success("Assessment cancellation requested.")
      setCancelOpen(false)
      await load()
    } catch (e) {
      setCancelError(getErrorMessage(e, "Could not cancel the assessment."))
    } finally {
      setCancelBusy(false)
    }
  }

  /**
   * Generate a report scoped to THIS assessment only, using the same explicit
   * scope contract as the Reports page: the backend validates the assessment
   * target id and isolates findings to it server-side.
   */
  const generateReport = async () => {
    setReportBusy(true)
    try {
      const report = await api.reports.create({
        report_type: "findings_export",
        formats: ["pdf"],
        report_scope: "individual_assessment",
        assessment_target_id: params.id,
        title: `${assessment?.assessment_name ?? "Individual Assessment"} — Report`,
      })
      toast.success("Report generation queued. Open Reports to download it.")
      return report
    } catch (e) {
      toast.error(getErrorMessage(e, "Could not queue the report."))
    } finally {
      setReportBusy(false)
    }
  }

  if (loading) {
    return <DashboardShell title="Individual Assessment" description="Loading assessment progress…" />
  }
  if (!assessment) {
    return (
      <DashboardShell title="Individual Assessment" description="">
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">{error || "Assessment not found."}</div>
      </DashboardShell>
    )
  }

  const active = ["pending", "queued", "running"].includes(assessment.status)
  const indeterminate = active && assessment.finished_jobs === 0

  return (
    <DashboardShell title={assessment.assessment_name} description={`${assessment.target_name} — ${assessment.target}`}>
      <div className="space-y-6">
        <BackButton fallbackHref="/individual" />
        {error && <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">{error}</div>}

        <section className="rounded-lg border border-gray-200 bg-white p-4 sm:p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <span className={`rounded px-2 py-0.5 text-xs font-medium ${STATUS_STYLES[assessment.status] || "bg-gray-100 text-gray-700"}`}>{assessment.status}</span>
              <span className="text-sm text-gray-600">{assessment.target_type === "host_network" ? "Host / Network" : "Web Application"}</span>
            </div>
            <div className="flex items-center gap-2">
              {assessment.archived_at ? (
                <button
                  onClick={async () => {
                    try {
                      await api.scans.individualRestore(assessment.assessment_id)
                      toast.success("Assessment restored.")
                      await load()
                    } catch (e) {
                      toast.error(getErrorMessage(e, "Could not restore the assessment."))
                    }
                  }}
                  className="rounded border border-gray-300 bg-white px-3 py-1.5 text-sm font-medium text-gray-700 hover:bg-gray-50"
                >
                  Restore
                </button>
              ) : (
                <>
                  {assessment.can_edit && (
                    <button onClick={() => setActionMode("edit")} className="rounded border border-gray-300 bg-white px-3 py-1.5 text-sm font-medium text-blue-600 hover:bg-blue-50">Edit</button>
                  )}
                  {assessment.can_rerun && (
                    <button onClick={() => setActionMode("run")} className="rounded border border-gray-300 bg-white px-3 py-1.5 text-sm font-medium text-green-700 hover:bg-green-50">Run again</button>
                  )}
                  {assessment.can_archive && (
                    <button onClick={() => setActionMode("archive")} className="rounded border border-gray-300 bg-white px-3 py-1.5 text-sm font-medium text-red-600 hover:bg-red-50">Archive</button>
                  )}
                </>
              )}
              <button
                onClick={generateReport}
                disabled={reportBusy || assessment.findings.length === 0}
                className="rounded bg-gray-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-gray-800 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {reportBusy ? "Queuing…" : "Generate report"}
              </button>
              {assessment.can_cancel && (
                <button onClick={() => { setCancelOpen(true); setCancelError(null) }} className="rounded bg-red-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-red-700">Cancel assessment</button>
              )}
            </div>
          </div>

          {assessment.archived_at && (
            <div role="status" className="mt-3 rounded border border-gray-200 bg-gray-50 p-3 text-xs text-gray-600">
              This assessment is archived {assessment.archive_reason ? `(${assessment.archive_reason})` : ""}. Its findings, scans and reports remain available.
            </div>
          )}

          <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
            <div><dt className="text-xs text-gray-500">Target name</dt><dd className="break-words font-medium text-gray-900">{assessment.target_name}</dd></div>
            <div><dt className="text-xs text-gray-500">Target value</dt><dd className="break-all font-mono text-xs text-gray-700">{assessment.target}</dd></div>
            <div><dt className="text-xs text-gray-500">Started</dt><dd className="text-gray-700">{assessment.started_at ? new Date(assessment.started_at).toLocaleString() : "Not started"}</dd></div>
            <div><dt className="text-xs text-gray-500">Elapsed</dt><dd className="text-gray-700">{formatElapsed(assessment.elapsed_seconds)}</dd></div>
          </dl>

          <div className="mt-5">
            <div className="mb-1 flex items-center justify-between text-xs text-gray-500">
              <span>{assessment.finished_jobs}/{assessment.total_jobs} scanner jobs finished</span>
              <span>{indeterminate ? "In progress" : `${assessment.progress_percent}%`}</span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-gray-200" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={indeterminate ? undefined : assessment.progress_percent} aria-label="Assessment job completion">
              {indeterminate ? <div className="h-full w-1/3 animate-pulse rounded-full bg-blue-500" /> : <div className="h-full rounded-full bg-green-500 transition-all" style={{ width: `${assessment.progress_percent}%` }} />}
            </div>
            <p className="mt-2 text-[11px] text-gray-500">Progress is based on completed, failed, or cancelled scanner jobs. Running scanners show their reported stage below.</p>
          </div>
        </section>

        <section className="rounded-lg border border-gray-200 bg-white">
          <div className="border-b border-gray-200 bg-gray-50 px-4 py-3 text-sm font-medium text-gray-700">Scanner progress</div>
          <div className="divide-y divide-gray-100">
            {assessment.scanners.map((scanner) => (
              <div key={scanner.job_id} className="flex flex-wrap items-center justify-between gap-3 p-4">
                <div className="min-w-0">
                  <div className="text-sm font-medium text-gray-900">{scanner.scanner_label}</div>
                  <div className="text-xs text-gray-500">{scanner.progress_state}</div>
                  {scanner.error_message && (
                    <div className="mt-1 break-words text-xs text-red-700">{scanner.error_message}</div>
                  )}
                </div>
                <div className="flex items-center gap-3">
                  <span className={`rounded px-2 py-0.5 text-xs font-medium ${STATUS_STYLES[scanner.status] || "bg-gray-100 text-gray-700"}`}>{scanner.status}</span>
                  <Link href={`/assessment/${scanner.job_id}`} className="text-xs text-blue-600 hover:underline">Scanner details</Link>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-gray-200 bg-white">
          <div className="border-b border-gray-200 bg-gray-50 px-4 py-3 text-sm font-medium text-gray-700">Findings ({assessment.findings.length})</div>
          {assessment.findings.length === 0 ? (
            <p className="p-6 text-center text-sm text-gray-500">
              {assessment.status === "completed" ? "No security findings were recorded for this assessment." : "Findings appear as scanner jobs complete."}
            </p>
          ) : (
            <div className="divide-y divide-gray-100">
              {assessment.findings.map((finding) => (
                <article key={finding.id} className="space-y-2 p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`rounded px-2 py-0.5 text-xs font-bold uppercase ${SEVERITY_STYLES[finding.severity] || "bg-gray-100 text-gray-700"}`}>{finding.severity}</span>
                    <h3 className="text-sm font-medium text-gray-900">{finding.title}</h3>
                    <span className="rounded bg-blue-50 px-2 py-0.5 text-xs text-blue-700">{finding.verification_status.replace("_", " ")}</span>
                  </div>
                  {(finding.affected_asset || finding.url) && <p className="break-all text-xs text-gray-500">{finding.affected_asset}{finding.url ? ` — ${finding.url}` : ""}</p>}
                  {finding.description && <p className="text-sm text-gray-700">{finding.description}</p>}
                  {(finding.cve_id || finding.cwe_id) && (
                    <div className="flex flex-wrap gap-2 text-xs">
                      {finding.cve_id && <span className="rounded bg-red-50 px-2 py-0.5 font-mono text-red-700">{finding.cve_id}</span>}
                      {finding.cwe_id && <span className="rounded bg-purple-50 px-2 py-0.5 font-mono text-purple-700">{finding.cwe_id}</span>}
                    </div>
                  )}
                  {finding.evidence && <details><summary className="cursor-pointer text-xs text-blue-600">Evidence</summary><pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap rounded bg-gray-50 p-2 text-xs text-gray-800">{finding.evidence}</pre></details>}
                  {finding.remediation && <p className="text-xs text-gray-600"><span className="font-medium">Remediation:</span> {finding.remediation}</p>}
                </article>
              ))}
            </div>
          )}
        </section>
      </div>

      <IndividualAssessmentDialogs
        assessment={{
          assessment_id: assessment.assessment_id,
          assessment_name: assessment.assessment_name,
          target_name: assessment.target_name,
          target: assessment.target,
          saved_profile: assessment.saved_profile,
          has_active_scan: assessment.has_active_scan,
          can_edit: assessment.can_edit,
          can_rerun: assessment.can_rerun,
          can_archive: assessment.can_archive,
          archived_at: assessment.archived_at,
        }}
        mode={actionMode}
        onClose={() => setActionMode(null)}
        onDone={load}
      />

      <Modal
        open={cancelOpen}
        title="Cancel this assessment?"
        description="All queued and running scanner jobs will be cancelled. Completed results are preserved. This cannot be undone."
        confirmLabel="Cancel assessment"
        danger
        busy={cancelBusy}
        error={cancelError}
        onConfirm={confirmCancel}
        onClose={() => { if (!cancelBusy) setCancelOpen(false) }}
      />
    </DashboardShell>
  )
}

"use client"

import Link from "next/link"
import { useCallback, useEffect, useState } from "react"
import { api, getErrorMessage } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"
import IndividualAssessmentDialogs, { type IndividualRow } from "@/components/IndividualAssessmentDialogs"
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
}

type IndividualAssessment = {
  assessment_id: string
  assessment_name: string
  target_id: string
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
  has_active_scan: boolean
  can_edit: boolean
  can_rerun: boolean
  can_archive: boolean
  saved_profile: string
}

const STATUS_STYLES: Record<string, string> = {
  pending: "bg-gray-100 text-gray-700",
  queued: "bg-blue-100 text-blue-700",
  running: "bg-yellow-100 text-yellow-700",
  completed: "bg-green-100 text-green-700",
  failed: "bg-red-100 text-red-700",
  cancelled: "bg-purple-100 text-purple-700",
}

const TYPE_LABELS: Record<string, string> = {
  host_network: "Host / Network",
  web_application: "Web Application",
}

function formatElapsed(seconds: number | null): string {
  if (seconds == null) return "—"
  if (seconds < 60) return `${seconds}s`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}m ${seconds % 60}s`
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`
}

function ProgressBar({ assessment }: { assessment: IndividualAssessment }) {
  const active = ["pending", "queued", "running"].includes(assessment.status)
  const indeterminate = active && assessment.finished_jobs === 0
  return (
    <div>
      <div className="mb-1 flex items-center justify-between text-xs text-gray-500">
        <span>{assessment.finished_jobs}/{assessment.total_jobs} scanner jobs finished</span>
        <span>{indeterminate ? "In progress" : `${assessment.progress_percent}%`}</span>
      </div>
      <div
        className="h-2 w-full overflow-hidden rounded-full bg-gray-200"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={indeterminate ? undefined : assessment.progress_percent}
        aria-label="Assessment job completion"
      >
        {indeterminate ? (
          <div className="h-full w-1/3 animate-pulse rounded-full bg-blue-500" />
        ) : (
          <div className="h-full rounded-full bg-green-500 transition-all" style={{ width: `${assessment.progress_percent}%` }} />
        )}
      </div>
    </div>
  )
}

export default function IndividualScansPage() {
  const toast = useToast()
  const [assessments, setAssessments] = useState<IndividualAssessment[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [cancelling, setCancelling] = useState<IndividualAssessment | null>(null)
  const [cancelBusy, setCancelBusy] = useState(false)
  const [cancelError, setCancelError] = useState<string | null>(null)
  const [includeArchived, setIncludeArchived] = useState(false)
  const [dialog, setDialog] = useState<{ row: IndividualAssessment; mode: "edit" | "run" | "archive" } | null>(null)

  const load = useCallback(async () => {
    try {
      setAssessments(await api.scans.individualList({ include_archived: includeArchived }))
      setError(null)
    } catch (e) {
      setError(getErrorMessage(e, "Failed to load individual assessments."))
    } finally {
      setLoading(false)
    }
  }, [includeArchived])

  useEffect(() => {
    load()
    const interval = setInterval(load, 5000)
    return () => clearInterval(interval)
  }, [load])

  const confirmCancel = async () => {
    if (!cancelling) return
    setCancelBusy(true)
    setCancelError(null)
    try {
      await api.scans.individualCancel(cancelling.assessment_id)
      toast.success("Assessment cancellation requested.")
      setCancelling(null)
      await load()
    } catch (e) {
      setCancelError(getErrorMessage(e, "Could not cancel the assessment."))
    } finally {
      setCancelBusy(false)
    }
  }

  return (
    <DashboardShell
      title="Individual Scans"
      description="Monitor unified assessments and the real status of each applicable scanner."
    >
      <div className="space-y-4">
        <div className="flex items-center justify-between gap-3">
          <p className="text-xs text-gray-500">
            Individual assessments are managed here, separately from campaigns.
          </p>
          <label className="flex items-center gap-2 text-xs text-gray-600">
            <input
              type="checkbox"
              checked={includeArchived}
              onChange={(e) => setIncludeArchived(e.target.checked)}
            />
            Show archived
          </label>
        </div>
        {error && (
          <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">{error}</div>
        )}
        {loading ? (
          <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-sm text-gray-500">Loading individual assessments…</div>
        ) : assessments.length === 0 ? (
          <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-sm text-gray-500">
            No individual assessments yet. Start one from the Dashboard.
          </div>
        ) : (
          assessments.map((assessment) => (
            <article key={assessment.assessment_id} className="min-w-0 rounded-lg border border-gray-200 bg-white p-4 sm:p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <Link href={`/individual/${assessment.assessment_id}`} className="break-words text-sm font-semibold text-blue-600 hover:underline">
                    {assessment.assessment_name}
                  </Link>
                  <p className="mt-1 break-all font-mono text-xs text-gray-500">{assessment.target_name} — {assessment.target}</p>
                </div>
                <div className="flex items-center gap-2">
                  {assessment.archived_at && (
                    <span className="rounded bg-gray-200 px-2 py-0.5 text-xs font-medium text-gray-600">archived</span>
                  )}
                  <span className={`rounded px-2 py-0.5 text-xs font-medium ${STATUS_STYLES[assessment.status] || "bg-gray-100 text-gray-700"}`}>
                    {assessment.status}
                  </span>
                </div>
              </div>

              <div className="mt-4 grid gap-3 text-xs text-gray-600 sm:grid-cols-2 lg:grid-cols-4">
                <div><span className="block text-gray-400">Target type</span>{TYPE_LABELS[assessment.target_type] || assessment.target_type}</div>
                <div><span className="block text-gray-400">Started</span>{assessment.started_at ? new Date(assessment.started_at).toLocaleString() : "Not started"}</div>
                <div><span className="block text-gray-400">Elapsed</span>{formatElapsed(assessment.elapsed_seconds)}</div>
                <div><span className="block text-gray-400">Findings</span>{assessment.findings_count}</div>
              </div>

              <div className="mt-4">
                <ProgressBar assessment={assessment} />
              </div>

              <div className="mt-4 flex flex-wrap gap-2">
                {assessment.scanners.map((scanner) => (
                  <span key={scanner.job_id} className="inline-flex items-center gap-1 rounded border border-gray-200 bg-gray-50 px-2 py-1 text-xs text-gray-600" title={scanner.progress_state}>
                    <span className="font-medium text-gray-800">{scanner.scanner_label}</span>
                    <span className={`rounded px-1.5 py-0.5 ${STATUS_STYLES[scanner.status] || "bg-gray-100 text-gray-700"}`}>{scanner.status}</span>
                  </span>
                ))}
              </div>

              <div className="mt-4 flex flex-wrap justify-end gap-2">
                <Link href={`/individual/${assessment.assessment_id}`} className="rounded border border-gray-300 px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50">View</Link>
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
                    className="rounded border border-gray-300 px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
                  >
                    Restore
                  </button>
                ) : (
                  <>
                    {assessment.can_edit && (
                      <button onClick={() => setDialog({ row: assessment, mode: "edit" })} className="rounded border border-gray-300 px-3 py-1.5 text-xs font-medium text-blue-600 hover:bg-blue-50">Edit</button>
                    )}
                    {assessment.can_rerun && (
                      <button onClick={() => setDialog({ row: assessment, mode: "run" })} className="rounded border border-gray-300 px-3 py-1.5 text-xs font-medium text-green-700 hover:bg-green-50">Run again</button>
                    )}
                    {assessment.can_archive && (
                      <button onClick={() => setDialog({ row: assessment, mode: "archive" })} className="rounded border border-gray-300 px-3 py-1.5 text-xs font-medium text-red-600 hover:bg-red-50">Archive</button>
                    )}
                  </>
                )}
                {assessment.can_cancel && (
                  <button onClick={() => { setCancelling(assessment); setCancelError(null) }} className="rounded bg-red-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-red-700">Cancel</button>
                )}
              </div>
            </article>
          ))
        )}
      </div>

      {dialog && (
        <IndividualAssessmentDialogs
          assessment={dialog.row as unknown as IndividualRow}
          mode={dialog.mode}
          onClose={() => setDialog(null)}
          onDone={load}
        />
      )}

      <Modal
        open={cancelling !== null}
        title="Cancel this assessment?"
        description={cancelling ? `All queued and running scanner jobs for "${cancelling.assessment_name}" will be cancelled. Completed results are preserved.` : ""}
        confirmLabel="Cancel assessment"
        danger
        busy={cancelBusy}
        error={cancelError}
        onConfirm={confirmCancel}
        onClose={() => { if (!cancelBusy) setCancelling(null) }}
      />
    </DashboardShell>
  )
}

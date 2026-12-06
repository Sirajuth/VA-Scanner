"use client"

import Link from "next/link"
import { useEffect, useState, useCallback } from "react"
import DashboardShell from "@/components/DashboardShell"
import Modal from "@/components/Modal"
import { useToast } from "@/components/Toast"
import { api, getErrorMessage } from "@/app/api"

type QueueStats = {
  total: number; pending: number; queued: number; running: number;
  completed: number; failed: number; cancelled: number;
  max_active: number; active_count: number;
}

type ScanJob = {
  id: string
  campaign_target_id: string
  scanner_type: string
  scanner_label?: string | null
  display_name?: string | null
  target?: string | null
  status: string
  celery_task_id: string | null
  queued_at: string | null
  started_at: string | null
  completed_at: string | null
  dispatch_state: string
  progress_state: string
  retry_count: number
  max_retries: number
  cancel_requested: boolean
  worker_name: string | null
  error_message: string | null
  created_at: string
  updated_at: string
}

const STATUS_COLORS: Record<string, string> = {
  pending: "bg-gray-100 text-gray-700",
  queued: "bg-blue-100 text-blue-700",
  running: "bg-yellow-100 text-yellow-700",
  completed: "bg-green-100 text-green-700",
  failed: "bg-red-100 text-red-700",
  cancelled: "bg-purple-100 text-purple-700",
}

const STATUS_FILTERS = [
  { label: "All", value: "" },
  { label: "Pending", value: "pending" },
  { label: "Queued", value: "queued" },
  { label: "Running", value: "running" },
  { label: "Completed", value: "completed" },
  { label: "Failed", value: "failed" },
  { label: "Cancelled", value: "cancelled" },
]

function formatDuration(started: string | null, completed: string | null): string {
  if (!started) return "—"
  const start = new Date(started).getTime()
  const end = completed ? new Date(completed).getTime() : Date.now()
  const seconds = Math.floor((end - start) / 1000)
  if (seconds < 60) return `${seconds}s`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}m ${seconds % 60}s`
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`
}

function formatDate(iso: string | null): string {
  if (!iso) return "—"
  return new Date(iso).toLocaleString()
}

export default function QueuePage() {
  const toast = useToast()
  const [stats, setStats] = useState<QueueStats | null>(null)
  const [jobs, setJobs] = useState<ScanJob[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [statusFilter, setStatusFilter] = useState("")
  const [polling, setPolling] = useState(true)
  // Pending destructive action awaiting confirmation.
  const [confirm, setConfirm] = useState<{ kind: "cancel" | "delete"; id: string; name: string } | null>(null)
  const [confirmBusy, setConfirmBusy] = useState(false)
  const [confirmError, setConfirmError] = useState<string | null>(null)

  const refresh = useCallback(async () => {
    try {
      const [s, j] = await Promise.all([
        api.scans.stats(),
        api.scans.queue(statusFilter ? { status: statusFilter, limit: 100 } : { limit: 100 }),
      ])
      setStats(s)
      setJobs(j)
      setError(null)
    } catch (e) {
      setError(getErrorMessage(e, "Failed to load the scan queue."))
    } finally {
      setLoading(false)
    }
  }, [statusFilter])

  useEffect(() => {
    setLoading(true)
    refresh()
  }, [statusFilter])

  useEffect(() => {
    if (!polling) return
    const interval = setInterval(refresh, 5000)
    return () => clearInterval(interval)
  }, [polling, refresh])

  const closeConfirm = () => {
    setConfirm(null)
    setConfirmError(null)
    setConfirmBusy(false)
  }

  const handleConfirm = async () => {
    if (!confirm) return
    setConfirmBusy(true)
    setConfirmError(null)
    try {
      if (confirm.kind === "cancel") {
        await api.scans.cancel(confirm.id)
        toast.success("Cancellation requested. Running scans stop gracefully.")
      } else {
        await api.scans.delete(confirm.id)
        toast.success("Job removed from the queue.")
      }
      closeConfirm()
      await refresh()
    } catch (e) {
      const message = getErrorMessage(e, "The action could not be completed.")
      // Surface the failure inside the dialog so the user can retry or dismiss.
      setConfirmError(message)
      setConfirmBusy(false)
    }
  }

  const handleRetry = async (id: string) => {
    try {
      await api.scans.retry(id)
      toast.success("Retry scheduled.")
      refresh()
    } catch (e) {
      toast.error(getErrorMessage(e, "Could not schedule a retry."))
    }
  }

  const handleReconcile = async () => {
    try {
      await api.scans.reconcile()
      refresh()
    } catch (e) {
      setError(getErrorMessage(e, "Could not reconcile the queue."))
    }
  }

  return (
    <DashboardShell
      title="Scan Queue"
      description="Monitor active campaigns, target scans, and orchestration state."
    >
      {error && (
        <div className="mb-4 rounded-lg border border-red-200 bg-red-50 p-3 text-red-700 text-sm">
          {error}
        </div>
      )}

      {stats && (
        <div className="mb-6 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5 xl:grid-cols-8">
          <StatCard label="Total" value={stats.total} />
          <StatCard label="Pending" value={stats.pending} />
          <StatCard label="Queued" value={stats.queued} />
          <StatCard label="Running" value={stats.running} />
          <StatCard label="Completed" value={stats.completed} />
          <StatCard label="Failed" value={stats.failed} />
          <StatCard label="Cancelled" value={stats.cancelled} />
          <StatCard label="Concurrency" value={`${stats.running}/${stats.max_active}`} />
        </div>
      )}

      <div className="mb-4 flex flex-wrap items-center gap-2">
        {STATUS_FILTERS.map(f => (
          <button
            key={f.value}
            onClick={() => setStatusFilter(f.value)}
            className={`rounded-md px-3 py-1.5 text-sm font-medium ${
              statusFilter === f.value
                ? "bg-gray-900 text-white"
                : "border border-gray-300 bg-white text-gray-700 hover:bg-gray-50"
            }`}
          >
            {f.label}
          </button>
        ))}
        <button
          onClick={() => setPolling(!polling)}
          className="ml-auto rounded-md border border-gray-300 bg-white px-3 py-1.5 text-sm text-gray-600 hover:bg-gray-50"
        >
          {polling ? "⏸ Pause" : "▶ Resume"}
        </button>
        <button
          onClick={handleReconcile}
          className="rounded-md border border-gray-300 bg-white px-3 py-1.5 text-sm text-gray-600 hover:bg-gray-50"
        >
          Reconcile
        </button>
      </div>

      {loading ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">
          Loading queue…
        </div>
      ) : jobs.length === 0 ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">
          No jobs in the queue.
        </div>
      ) : (
        <div className="w-full rounded-lg border border-gray-200 bg-white">
          <table className="w-full table-fixed text-left">
            <thead className="bg-gray-50">
              <tr>
                <Th className="w-[34%]">Job</Th>
                <Th className="w-[12%]">Scanner</Th>
                <Th className="w-[14%]">Status</Th>
                <Th className="w-[18%]">Progress</Th>
                <Th className="w-[12%]">Timing</Th>
                <Th className="w-[10%] text-right">Actions</Th>
              </tr>
            </thead>
            <tbody>
              {jobs.map(j => (
                <tr key={j.id} className="border-t border-gray-100 align-top">
                  <Td className="min-w-0">
                    <Link href={`/assessment/${j.id}`} title={j.display_name || j.id} className="block truncate text-xs font-medium text-blue-600 hover:underline">
                      {j.display_name || j.id}
                    </Link>
                    <span className="block truncate font-mono text-[10px] text-gray-400" title={j.target || j.campaign_target_id}>
                      {j.target || j.campaign_target_id.slice(0, 8)}
                    </span>
                    {j.error_message && j.status === "failed" && (
                      <span className="mt-0.5 block truncate text-[10px] text-red-600" title="Scan failed">
                        Scan failed
                      </span>
                    )}
                  </Td>
                  <Td className="truncate text-xs">{j.scanner_label || j.scanner_type}</Td>
                  <Td>
                    <span className={`inline-block rounded px-2 py-0.5 text-xs font-medium ${STATUS_COLORS[j.status] || "bg-gray-100"}`}>
                      {j.status}
                    </span>
                  </Td>
                  <Td className="truncate text-xs text-gray-600" title={`${j.progress_state} · ${j.worker_name || "no worker"}`}>
                    {j.progress_state}
                  </Td>
                  <Td className="truncate text-xs text-gray-600" title={`Created ${formatDate(j.created_at)}`}>
                    {formatDuration(j.started_at, j.completed_at)}
                    <span className="block text-[10px] text-gray-400">retry {j.retry_count}/{j.max_retries}</span>
                  </Td>
                  <Td className="text-right">
                    <div className="flex flex-wrap justify-end gap-1">
                      {(j.status === "queued" || j.status === "running") && (
                        <button
                          onClick={() => setConfirm({ kind: "cancel", id: j.id, name: j.display_name || j.target || j.id })}
                          className="rounded px-2 py-0.5 text-xs text-red-600 hover:bg-red-50"
                        >
                          Cancel
                        </button>
                      )}
                      {/* Only non-running, non-terminal jobs can be deleted. */}
                      {(j.status === "pending" || j.status === "queued" || j.status === "failed") && (
                        <button
                          onClick={() => setConfirm({ kind: "delete", id: j.id, name: j.display_name || j.target || j.id })}
                          className="rounded px-2 py-0.5 text-xs text-gray-600 hover:bg-gray-100"
                        >
                          Delete
                        </button>
                      )}
                      {j.status === "failed" && j.retry_count < j.max_retries && (
                        <button
                          onClick={() => handleRetry(j.id)}
                          className="rounded px-2 py-0.5 text-xs text-blue-600 hover:bg-blue-50"
                        >
                          Retry
                        </button>
                      )}
                    </div>
                  </Td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <Modal
        open={confirm !== null}
        title={confirm?.kind === "cancel" ? "Cancel this scan?" : "Delete this job?"}
        description={
          confirm?.kind === "cancel"
            ? `"${confirm?.name}" will be stopped. Running scans are torn down gracefully and partial results are preserved. This cannot be undone.`
            : `"${confirm?.name}" will be permanently removed from the queue and its job history deleted. This cannot be undone.`
        }
        confirmLabel={confirm?.kind === "cancel" ? "Cancel scan" : "Delete job"}
        danger
        busy={confirmBusy}
        error={confirmError}
        onConfirm={handleConfirm}
        onClose={closeConfirm}
      />
    </DashboardShell>
  )
}

function StatCard({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="rounded-lg border border-gray-200 bg-white p-3">
      <div className="text-xs font-medium text-gray-500">{label}</div>
      <div className="mt-1 text-2xl font-semibold text-gray-900">{value}</div>
    </div>
  )
}

function Th({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return (
    <th className={`px-3 py-3 text-xs font-medium uppercase tracking-wide text-gray-500 ${className}`}>
      {children}
    </th>
  )
}

function Td({ children, className = "", title }: { children: React.ReactNode; className?: string; title?: string }) {
  return (
    <td className={`px-3 py-3 ${className}`} title={title}>
      {children}
    </td>
  )
}
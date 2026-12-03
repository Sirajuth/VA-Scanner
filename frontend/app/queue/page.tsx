"use client"

import { useEffect, useState, useCallback } from "react"
import DashboardShell from "@/components/DashboardShell"
import { api } from "@/app/api"

type QueueStats = {
  total: number; pending: number; queued: number; running: number;
  completed: number; failed: number; cancelled: number;
  max_active: number; active_count: number;
}

type ScanJob = {
  id: string
  campaign_target_id: string
  scanner_type: string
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
  const [stats, setStats] = useState<QueueStats | null>(null)
  const [jobs, setJobs] = useState<ScanJob[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [statusFilter, setStatusFilter] = useState("")
  const [polling, setPolling] = useState(true)

  const refresh = useCallback(async () => {
    try {
      const [s, j] = await Promise.all([
        api.scans.stats(),
        api.scans.queue(statusFilter ? { status: statusFilter, limit: 100 } : { limit: 100 }),
      ])
      setStats(s)
      setJobs(j)
      setError(null)
    } catch (e: any) {
      setError(e.message || "Failed to load queue")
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

  const handleCancel = async (id: string) => {
    try {
      await api.scans.cancel(id)
      refresh()
    } catch (e: any) {
      setError(e.message)
    }
  }

  const handleRetry = async (id: string) => {
    try {
      await api.scans.retry(id)
      refresh()
    } catch (e: any) {
      setError(e.message)
    }
  }

  const handleReconcile = async () => {
    try {
      await api.scans.reconcile()
      refresh()
    } catch (e: any) {
      setError(e.message)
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
        <div className="overflow-x-auto rounded-lg border border-gray-200 bg-white">
          <table className="w-full text-left">
            <thead className="bg-gray-50">
              <tr>
                <Th>ID</Th>
                <Th>Scanner</Th>
                <Th>Status</Th>
                <Th>Progress</Th>
                <Th>Worker</Th>
                <Th>Created</Th>
                <Th>Duration</Th>
                <Th>Retries</Th>
                <Th>Actions</Th>
              </tr>
            </thead>
            <tbody>
              {jobs.map(j => (
                <tr key={j.id} className="border-t border-gray-100">
                  <Td>
                    <span className="font-mono text-xs text-gray-600">
                      {j.id.slice(0, 8)}…
                    </span>
                  </Td>
                  <Td>{j.scanner_type}</Td>
                  <Td>
                    <span className={`inline-block rounded px-2 py-0.5 text-xs font-medium ${STATUS_COLORS[j.status] || "bg-gray-100"}`}>
                      {j.status}
                    </span>
                  </Td>
                  <Td>
                    <span className="text-xs text-gray-600">{j.progress_state}</span>
                  </Td>
                  <Td>
                    <span className="text-xs text-gray-600">{j.worker_name || "—"}</span>
                  </Td>
                  <Td>
                    <span className="text-xs text-gray-600">{formatDate(j.created_at)}</span>
                  </Td>
                  <Td>
                    <span className="text-xs text-gray-600">{formatDuration(j.started_at, j.completed_at)}</span>
                  </Td>
                  <Td>
                    <span className="text-xs text-gray-600">
                      {j.retry_count}/{j.max_retries}
                    </span>
                  </Td>
                  <Td>
                    <div className="flex gap-1">
                      {(j.status === "queued" || j.status === "running") && (
                        <button
                          onClick={() => handleCancel(j.id)}
                          className="rounded px-2 py-0.5 text-xs text-red-600 hover:bg-red-50"
                        >
                          Cancel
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

function Th({ children }: { children: React.ReactNode }) {
  return (
    <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">
      {children}
    </th>
  )
}

function Td({ children }: { children: React.ReactNode }) {
  return (
    <td className="px-4 py-3">
      {children}
    </td>
  )
}
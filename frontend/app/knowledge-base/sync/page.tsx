"use client"

import { useEffect, useState } from "react"
import { api } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"

type SyncRecord = {
  id: string
  provider: string
  sync_type: string
  started_at: string
  completed_at: string | null
  status: string
  records_fetched: number
  records_inserted: number
  records_updated: number
  records_skipped: number
  error_count: number
  error_summary: string | null
  execution_duration_seconds: number | null
}

const PROVIDERS = ["nvd", "kev", "epss"]

export default function SyncManagementPage() {
  const [history, setHistory] = useState<SyncRecord[]>([])
  const [meta, setMeta] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [syncing, setSyncing] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const result = await api.intelligence.syncHistory({ per_page: 20 })
      setHistory(result.items)
      setMeta(result.meta)
    } catch (e: any) {
      setError(e.message || "Failed to load sync history")
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  const trigger = async (provider: string) => {
    setSyncing(provider)
    setMessage(null)
    setError(null)
    try {
      const rec = await api.intelligence.triggerSync({ provider, sync_type: "incremental" })
      setMessage(`${provider} sync started (status: ${rec.status}). Refresh to see updates.`)
      await load()
    } catch (e: any) {
      setError(e.message || `Failed to trigger ${provider} sync`)
    } finally {
      setSyncing(null)
    }
  }

  const statusColor = (s: string) => {
    switch (s) {
      case "completed": return "bg-green-100 text-green-700"
      case "running": return "bg-blue-100 text-blue-700"
      case "failed": return "bg-red-100 text-red-700"
      case "partial": return "bg-yellow-100 text-yellow-700"
      default: return "bg-gray-100 text-gray-700"
    }
  }

  return (
    <DashboardShell
      title="Synchronization Management"
      description="Trigger intelligence provider syncs and review synchronization history and errors."
    >
      {error && (
        <div className="mb-4 rounded-md bg-red-50 border border-red-200 p-3 text-sm text-red-700">{error}</div>
      )}
      {message && (
        <div className="mb-4 rounded-md bg-green-50 border border-green-200 p-3 text-sm text-green-700">{message}</div>
      )}

      {/* Provider sync triggers */}
      <div className="mb-6 rounded-lg border border-gray-200 bg-white p-4">
        <h3 className="text-sm font-semibold text-gray-900 mb-3">Trigger Synchronization</h3>
        <div className="flex flex-wrap gap-3">
          {PROVIDERS.map((prov) => (
            <button
              key={prov}
              onClick={() => trigger(prov)}
              disabled={syncing !== null}
              className="rounded bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:bg-gray-300 uppercase"
            >
              {syncing === prov ? "Starting…" : `Sync ${prov}`}
            </button>
          ))}
        </div>
        <p className="mt-2 text-xs text-gray-500">
          Buttons are disabled while a sync is dispatching to prevent duplicate jobs.
        </p>
      </div>

      {/* Sync history */}
      {loading ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">Loading sync history…</div>
      ) : history.length === 0 ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">
          No synchronization runs recorded yet.
        </div>
      ) : (
        <>
          <div className="mb-2 text-sm text-gray-500">{meta?.total} synchronization runs</div>
          <div className="overflow-x-auto rounded-lg border border-gray-200 bg-white">
            <table className="min-w-full divide-y divide-gray-200 text-sm">
              <thead className="bg-gray-50">
                <tr>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">Provider</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">Type</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">Status</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">Fetched</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">Inserted</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">Updated</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">Errors</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">Duration</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">Started</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200">
                {history.map((rec) => (
                  <tr key={rec.id} className="hover:bg-gray-50">
                    <td className="px-4 py-3 font-medium text-gray-900 uppercase">{rec.provider}</td>
                    <td className="px-4 py-3 text-gray-700">{rec.sync_type}</td>
                    <td className="px-4 py-3">
                      <span className={`inline-block rounded px-2 py-0.5 text-xs font-medium ${statusColor(rec.status)}`}>
                        {rec.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-gray-700">{rec.records_fetched}</td>
                    <td className="px-4 py-3 text-gray-700">{rec.records_inserted}</td>
                    <td className="px-4 py-3 text-gray-700">{rec.records_updated}</td>
                    <td className={`px-4 py-3 ${rec.error_count > 0 ? "text-red-600 font-medium" : "text-gray-700"}`}>
                      {rec.error_count}
                    </td>
                    <td className="px-4 py-3 text-gray-700">
                      {rec.execution_duration_seconds != null ? `${rec.execution_duration_seconds.toFixed(1)}s` : "—"}
                    </td>
                    <td className="px-4 py-3 text-gray-500 text-xs">{new Date(rec.started_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </DashboardShell>
  )
}

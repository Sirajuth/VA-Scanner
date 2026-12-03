"use client"

import { useEffect, useState } from "react"
import Link from "next/link"
import { api } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"

type SyncStatus = {
  nvd: { record_count: number; is_running: boolean; last_success: string | null; last_attempt: string | null; last_attempt_status: string | null; last_error: string | null }
  kev: { record_count: number; is_running: boolean; last_success: string | null; last_attempt: string | null; last_attempt_status: string | null; last_error: string | null }
  epss: { record_count: number; is_running: boolean; last_success: string | null; last_attempt: string | null; last_attempt_status: string | null; last_error: string | null }
}

export default function KnowledgeBasePage() {
  const [status, setStatus] = useState<SyncStatus | null>(null)
  const [cveDist, setCveDist] = useState<{ critical: number; high: number; medium: number; low: number }>({ critical: 0, high: 0, medium: 0, low: 0 })
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [syncing, setSyncing] = useState<string | null>(null)

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const st = await api.intelligence.status()
      setStatus(st)
      // Fetch severity distribution
      const dist = { critical: 0, high: 0, medium: 0, low: 0 }
      for (const sev of ["critical", "high", "medium", "low"]) {
        const r = await api.intelligence.cves({ severity: sev, per_page: 1 })
        dist[sev as keyof typeof dist] = r.meta.total
      }
      setCveDist(dist)
    } catch (e: any) {
      setError(e.message || "Failed to load intelligence status")
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  const triggerSync = async (provider: string) => {
    setSyncing(provider)
    setError(null)
    try {
      await api.intelligence.triggerSync({ provider, sync_type: "incremental" })
      await load()
    } catch (e: any) {
      setError(e.message || `Failed to sync ${provider}`)
    } finally {
      setSyncing(null)
    }
  }

  const fmtDate = (d: string | null) => d ? new Date(d).toLocaleString() : "Never"

  const sevColor = (s: string) => {
    switch (s) {
      case "critical": return "bg-red-100 text-red-800"
      case "high": return "bg-orange-100 text-orange-800"
      case "medium": return "bg-yellow-100 text-yellow-800"
      case "low": return "bg-blue-100 text-blue-800"
      default: return "bg-gray-100 text-gray-800"
    }
  }

  return (
    <DashboardShell
      title="Knowledge Base"
      description="Vulnerability intelligence overview: CVEs, KEV, EPSS, and provider sync status."
    >
      {error && (
        <div className="mb-4 rounded-md bg-red-50 border border-red-200 p-3 text-sm text-red-700">
          {error}
        </div>
      )}

      {loading ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">
          Loading intelligence status…
        </div>
      ) : status ? (
        <div className="space-y-6">
          {/* Stats cards */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="rounded-lg border border-gray-200 bg-white p-4">
              <div className="text-sm text-gray-500">Total CVEs</div>
              <div className="mt-1 text-2xl font-semibold text-gray-900">{status.nvd.record_count}</div>
            </div>
            <div className="rounded-lg border border-gray-200 bg-white p-4">
              <div className="text-sm text-gray-500">KEV Entries</div>
              <div className="mt-1 text-2xl font-semibold text-red-600">{status.kev.record_count}</div>
            </div>
            <div className="rounded-lg border border-gray-200 bg-white p-4">
              <div className="text-sm text-gray-500">EPSS Scores</div>
              <div className="mt-1 text-2xl font-semibold text-gray-900">{status.epss.record_count}</div>
            </div>
            <div className="rounded-lg border border-gray-200 bg-white p-4">
              <div className="text-sm text-gray-500">CVSS Distribution</div>
              <div className="mt-2 flex flex-wrap gap-1">
                {Object.entries(cveDist).map(([sev, count]) => (
                  <span key={sev} className={`inline-block rounded px-2 py-0.5 text-xs font-medium ${sevColor(sev)}`}>
                    {sev}: {count}
                  </span>
                ))}
              </div>
            </div>
          </div>

          {/* Provider status */}
          <div className="rounded-lg border border-gray-200 bg-white overflow-hidden">
            <div className="px-5 py-4 border-b border-gray-200 flex justify-between items-center">
              <h3 className="text-sm font-semibold text-gray-900">Intelligence Providers</h3>
              <Link href="/knowledge-base/sync" className="text-sm text-blue-600 hover:underline">
                Sync History →
              </Link>
            </div>
            <table className="min-w-full divide-y divide-gray-200 text-sm">
              <thead className="bg-gray-50">
                <tr>
                  <th className="px-5 py-2 text-left font-medium text-gray-500">Provider</th>
                  <th className="px-5 py-2 text-left font-medium text-gray-500">Records</th>
                  <th className="px-5 py-2 text-left font-medium text-gray-500">Last Success</th>
                  <th className="px-5 py-2 text-left font-medium text-gray-500">Status</th>
                  <th className="px-5 py-2 text-right font-medium text-gray-500">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200">
                {(["nvd", "kev", "epss"] as const).map((prov) => {
                  const p = status[prov]
                  return (
                    <tr key={prov}>
                      <td className="px-5 py-3 font-medium text-gray-900 uppercase">{prov}</td>
                      <td className="px-5 py-3 text-gray-700">{p.record_count}</td>
                      <td className="px-5 py-3 text-gray-700">{fmtDate(p.last_success)}</td>
                      <td className="px-5 py-3">
                        <span className={`inline-block rounded px-2 py-0.5 text-xs font-medium ${
                          p.is_running ? "bg-blue-100 text-blue-700"
                          : p.last_attempt_status === "failed" ? "bg-red-100 text-red-700"
                          : p.last_success ? "bg-green-100 text-green-700"
                          : "bg-gray-100 text-gray-700"
                        }`}>
                          {p.is_running ? "Running" : p.last_attempt_status === "failed" ? "Error" : p.last_success ? "OK" : "Not synced"}
                        </span>
                      </td>
                      <td className="px-5 py-3 text-right">
                        <button
                          onClick={() => triggerSync(prov)}
                          disabled={syncing === prov || p.is_running}
                          className="rounded bg-blue-600 px-3 py-1 text-xs font-medium text-white hover:bg-blue-700 disabled:bg-gray-300"
                        >
                          {syncing === prov || p.is_running ? "Syncing…" : "Sync now"}
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>

          {/* Quick links */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <Link href="/knowledge-base/cves" className="rounded-lg border border-gray-200 bg-white p-4 hover:border-blue-300 transition-colors">
              <div className="text-sm font-semibold text-gray-900">CVE Explorer</div>
              <div className="mt-1 text-sm text-gray-500">Search and filter indexed CVEs by severity, CVSS, KEV, and date.</div>
            </Link>
            <Link href="/knowledge-base/sync" className="rounded-lg border border-gray-200 bg-white p-4 hover:border-blue-300 transition-colors">
              <div className="text-sm font-semibold text-gray-900">Synchronization Management</div>
              <div className="mt-1 text-sm text-gray-500">View sync history, status, and error details.</div>
            </Link>
          </div>
        </div>
      ) : null}
    </DashboardShell>
  )
}

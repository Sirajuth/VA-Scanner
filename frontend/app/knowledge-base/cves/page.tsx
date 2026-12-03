"use client"

import { useEffect, useState } from "react"
import Link from "next/link"
import { api } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"

type Cve = {
  cve_id: string
  description: string | null
  cvss_version: string | null
  cvss_base_score: number | null
  cvss_severity: string | null
  published_date: string | null
}

type PageResult = {
  items: Cve[]
  meta: { total: number; page: number; per_page: number; pages: number }
}

const SEVERITIES = ["", "critical", "high", "medium", "low"]

export default function CveExplorerPage() {
  const [data, setData] = useState<PageResult | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [q, setQ] = useState("")
  const [severity, setSeverity] = useState("")
  const [isKev, setIsKev] = useState(false)
  const [minCvss, setMinCvss] = useState("")
  const [page, setPage] = useState(1)

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const params: Record<string, any> = { page, per_page: 20 }
      if (q) params.q = q
      if (severity) params.severity = severity
      if (isKev) params.is_kev = true
      if (minCvss) params.min_cvss = Number(minCvss)
      const result = await api.intelligence.cves(params)
      setData(result)
    } catch (e: any) {
      setError(e.message || "Failed to load CVEs")
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [page, severity, isKev])

  const search = (e: React.FormEvent) => {
    e.preventDefault()
    setPage(1)
    load()
  }

  const sevColor = (s: string | null) => {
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
      title="CVE Explorer"
      description="Search and filter indexed CVEs by keyword, severity, KEV status, and CVSS score."
    >
      {error && (
        <div className="mb-4 rounded-md bg-red-50 border border-red-200 p-3 text-sm text-red-700">{error}</div>
      )}

      {/* Filters */}
      <form onSubmit={search} className="mb-4 rounded-lg border border-gray-200 bg-white p-4 space-y-3">
        <div className="flex flex-wrap gap-3 items-end">
          <div className="flex-1 min-w-[200px]">
            <label className="block text-xs font-medium text-gray-500 mb-1">Search (CVE ID or keyword)</label>
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE-2021-44228 or log4j"
              className="w-full rounded border border-gray-300 px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-blue-500" />
          </div>
          <div>
            <label className="block text-xs font-medium text-gray-500 mb-1">Severity</label>
            <select value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1) }}
              className="rounded border border-gray-300 px-3 py-2 text-sm">
              {SEVERITIES.map((s) => <option key={s} value={s}>{s || "All"}</option>)}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-gray-500 mb-1">Min CVSS</label>
            <input value={minCvss} onChange={(e) => setMinCvss(e.target.value)} placeholder="0-10"
              className="w-20 rounded border border-gray-300 px-3 py-2 text-sm" />
          </div>
          <label className="flex items-center gap-2 text-sm text-gray-700 pb-2">
            <input type="checkbox" checked={isKev} onChange={(e) => { setIsKev(e.target.checked); setPage(1) }} />
            KEV only
          </label>
          <button type="submit" className="rounded bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700">
            Search
          </button>
        </div>
      </form>

      {/* Results */}
      {loading ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">Loading CVEs…</div>
      ) : data && data.items.length === 0 ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">
          No CVEs match your filters. Run a knowledge base sync to populate intelligence.
        </div>
      ) : data ? (
        <>
          <div className="mb-2 text-sm text-gray-500">
            {data.meta.total} CVEs · page {data.meta.page} of {data.meta.pages}
          </div>
          <div className="overflow-hidden rounded-lg border border-gray-200 bg-white">
            <table className="min-w-full divide-y divide-gray-200 text-sm">
              <thead className="bg-gray-50">
                <tr>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">CVE ID</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">Description</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">CVSS</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">Severity</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-500">Published</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200">
                {data.items.map((cve) => (
                  <tr key={cve.cve_id} className="hover:bg-gray-50">
                    <td className="px-4 py-3">
                      <Link href={`/knowledge-base/cves/${cve.cve_id}`} className="font-mono text-blue-600 hover:underline">
                        {cve.cve_id}
                      </Link>
                    </td>
                    <td className="px-4 py-3 text-gray-700 max-w-md truncate">{cve.description || "—"}</td>
                    <td className="px-4 py-3 text-gray-900 font-medium">{cve.cvss_base_score ?? "—"}</td>
                    <td className="px-4 py-3">
                      <span className={`inline-block rounded px-2 py-0.5 text-xs font-medium ${sevColor(cve.cvss_severity)}`}>
                        {cve.cvss_severity || "unknown"}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-gray-500 text-xs">
                      {cve.published_date ? new Date(cve.published_date).toLocaleDateString() : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {/* Pagination */}
          <div className="mt-4 flex justify-between items-center">
            <button onClick={() => setPage((p) => Math.max(1, p - 1))} disabled={page <= 1}
              className="rounded border border-gray-300 px-3 py-1 text-sm disabled:opacity-50">Previous</button>
            <span className="text-sm text-gray-500">Page {data.meta.page}</span>
            <button onClick={() => setPage((p) => p + 1)} disabled={page >= data.meta.pages}
              className="rounded border border-gray-300 px-3 py-1 text-sm disabled:opacity-50">Next</button>
          </div>
        </>
      ) : null}
    </DashboardShell>
  )
}

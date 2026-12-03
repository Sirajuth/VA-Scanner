"use client"

import { useCallback, useEffect, useState } from "react"
import { api } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"

type Observation = {
  finding_id: string
  title: string
  severity: string
  detection_source: string
  cve_id: string | null
  affected_asset: string | null
  port: number | null
  protocol: string | null
  url: string | null
  verification_status: string
}

type Cluster = {
  cluster_id: string
  cve_id: string | null
  asset_identity: string | null
  observation_count: number
  observations: Observation[]
}

const sevColor = (s: string) => {
  switch (s) {
    case "critical": return "bg-red-100 text-red-800"
    case "high": return "bg-orange-100 text-orange-800"
    case "medium": return "bg-yellow-100 text-yellow-800"
    case "low": return "bg-blue-100 text-blue-800"
    default: return "bg-gray-100 text-gray-800"
  }
}

export default function CorrelationPage() {
  const [clusters, setClusters] = useState<Cluster[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [cveFilter, setCveFilter] = useState("")
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const result = await api.intelligence.correlation(cveFilter ? { cve_id: cveFilter } : undefined)
      setClusters(result.clusters)
    } catch (e: any) {
      setError(e.message || "Failed to load correlation")
    } finally {
      setLoading(false)
    }
  }, [cveFilter])

  useEffect(() => { load() }, [load])

  const toggle = (id: string) => setExpanded((p) => ({ ...p, [id]: !p[id] }))

  return (
    <DashboardShell
      title="Finding Correlation"
      description="Observations from different scanners grouped by shared CVE and asset identity. Original scanner findings are preserved and individually inspectable."
    >
      {error && (
        <div className="mb-4 rounded-md bg-red-50 border border-red-200 p-3 text-sm text-red-700">{error}</div>
      )}

      <div className="mb-6 rounded-lg border border-gray-200 bg-white p-4">
        <form
          onSubmit={(e) => { e.preventDefault(); load() }}
          className="flex flex-wrap items-end gap-3"
        >
          <div>
            <label className="block text-xs font-medium text-gray-600 mb-1">Filter by CVE ID</label>
            <input
              value={cveFilter}
              onChange={(e) => setCveFilter(e.target.value)}
              placeholder="CVE-2021-44228"
              className="rounded border border-gray-300 px-3 py-2 text-sm font-mono w-64"
            />
          </div>
          <button
            type="submit"
            className="rounded bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700"
          >
            Apply Filter
          </button>
          {cveFilter && (
            <button
              type="button"
              onClick={() => { setCveFilter(""); }}
              className="rounded border border-gray-300 px-4 py-2 text-sm text-gray-700 hover:bg-gray-50"
            >
              Clear
            </button>
          )}
        </form>
      </div>

      {loading ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">
          Loading correlation clusters…
        </div>
      ) : clusters.length === 0 ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">
          No correlated findings found. Clusters form only when observations from different scanners share a CVE and asset identity.
        </div>
      ) : (
        <div className="space-y-4">
          <div className="text-sm text-gray-500">
            {clusters.length} correlation cluster{clusters.length === 1 ? "" : "s"}
          </div>
          {clusters.map((cluster) => (
            <div key={cluster.cluster_id} className="rounded-lg border border-gray-200 bg-white">
              <button
                onClick={() => toggle(cluster.cluster_id)}
                className="w-full flex items-center justify-between p-4 text-left hover:bg-gray-50"
              >
                <div>
                  <span className="font-mono text-sm font-semibold text-gray-900">{cluster.cve_id}</span>
                  <span className="ml-3 text-sm text-gray-500">asset {cluster.asset_identity}</span>
                </div>
                <span className="rounded bg-gray-100 px-2 py-0.5 text-xs font-medium text-gray-700">
                  {cluster.observation_count} observation{cluster.observation_count === 1 ? "" : "s"}
                </span>
              </button>
              {expanded[cluster.cluster_id] && (
                <div className="border-t border-gray-200 p-4">
                  <div className="overflow-x-auto">
                    <table className="min-w-full divide-y divide-gray-200 text-sm">
                      <thead className="bg-gray-50">
                        <tr>
                          <th className="px-3 py-2 text-left font-medium text-gray-500">Finding ID</th>
                          <th className="px-3 py-2 text-left font-medium text-gray-500">Title</th>
                          <th className="px-3 py-2 text-left font-medium text-gray-500">Scanner</th>
                          <th className="px-3 py-2 text-left font-medium text-gray-500">Severity</th>
                          <th className="px-3 py-2 text-left font-medium text-gray-500">Port</th>
                          <th className="px-3 py-2 text-left font-medium text-gray-500">Verification</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-gray-200">
                        {cluster.observations.map((obs) => (
                          <tr key={obs.finding_id} className="hover:bg-gray-50">
                            <td className="px-3 py-2 font-mono text-xs text-gray-600">{obs.finding_id}</td>
                            <td className="px-3 py-2 text-gray-900">{obs.title}</td>
                            <td className="px-3 py-2 text-gray-700 uppercase">{obs.detection_source}</td>
                            <td className="px-3 py-2">
                              <span className={`inline-block rounded px-2 py-0.5 text-xs font-medium ${sevColor(obs.severity)}`}>
                                {obs.severity}
                              </span>
                            </td>
                            <td className="px-3 py-2 text-gray-700">{obs.port ?? "—"}</td>
                            <td className="px-3 py-2 text-gray-700">{obs.verification_status}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </DashboardShell>
  )
}
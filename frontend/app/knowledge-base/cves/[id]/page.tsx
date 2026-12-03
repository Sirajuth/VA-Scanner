"use client"

import { useEffect, useState } from "react"
import Link from "next/link"
import { useParams } from "next/navigation"
import { api } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"

type CveDetail = {
  cve_id: string
  description: string | null
  cvss_version: string | null
  cvss_base_score: number | null
  cvss_severity: string | null
  cvss_vector: string | null
  cwe_ids: string | null
  published_date: string | null
  last_modified_date: string | null
  vendors: string | null
  products: string | null
  reference_urls: string | null
  affected_version_ranges: string | null
  source: string
  last_retrieved_at: string | null
}

function parseJsonArray(value: string | null): string[] {
  if (!value) return []
  try {
    const parsed = JSON.parse(value)
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

export default function CveDetailPage() {
  const params = useParams()
  const cveId = params?.id as string
  const [cve, setCve] = useState<CveDetail | null>(null)
  const [epss, setEpss] = useState<any>(null)
  const [kev, setKev] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!cveId) return
    const load = async () => {
      setLoading(true)
      setError(null)
      try {
        const detail = await api.intelligence.cve(cveId)
        setCve(detail)
        // EPSS and KEV are optional — absence is not an error.
        try { setEpss(await api.intelligence.epss(cveId)) } catch { setEpss(null) }
        try { setKev(await api.intelligence.kevEntry(cveId)) } catch { setKev(null) }
      } catch (e: any) {
        setError(e.message || "Failed to load CVE details")
      } finally {
        setLoading(false)
      }
    }
    load()
  }, [cveId])

  const cweList = parseJsonArray(cve?.cwe_ids ?? null)
  const refs = parseJsonArray(cve?.reference_urls ?? null)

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
      title={cveId}
      description="CVE intelligence details with CVSS, CWE, EPSS, KEV, and references."
    >
      <Link href="/knowledge-base/cves" className="mb-4 inline-block text-sm text-blue-600 hover:underline">
        ← Back to CVE Explorer
      </Link>

      {error && (
        <div className="mb-4 rounded-md bg-red-50 border border-red-200 p-3 text-sm text-red-700">{error}</div>
      )}

      {loading ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">Loading CVE details…</div>
      ) : cve ? (
        <div className="space-y-4">
          {/* Summary card */}
          <div className="rounded-lg border border-gray-200 bg-white p-5">
            <div className="flex flex-wrap items-center gap-3 mb-3">
              <h3 className="text-lg font-mono font-semibold text-gray-900">{cve.cve_id}</h3>
              {cve.cvss_severity && (
                <span className={`rounded px-2 py-0.5 text-xs font-medium ${sevColor(cve.cvss_severity)}`}>
                  {cve.cvss_severity.toUpperCase()}
                </span>
              )}
              {kev && (
                <span className="rounded bg-red-100 text-red-800 px-2 py-0.5 text-xs font-medium">KEV — Known Exploited</span>
              )}
              <span className="text-xs text-gray-400">source: {cve.source}</span>
            </div>
            <p className="text-sm text-gray-700">{cve.description || "No description available."}</p>
          </div>

          {/* CVSS + EPSS grid */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="rounded-lg border border-gray-200 bg-white p-4">
              <div className="text-xs text-gray-500 uppercase">CVSS Base Score</div>
              <div className="mt-1 text-2xl font-semibold text-gray-900">{cve.cvss_base_score ?? "—"}</div>
              <div className="text-xs text-gray-500">v{cve.cvss_version || "?"}</div>
              {cve.cvss_vector && <div className="mt-2 text-xs font-mono text-gray-600 break-all">{cve.cvss_vector}</div>}
            </div>
            <div className="rounded-lg border border-gray-200 bg-white p-4">
              <div className="text-xs text-gray-500 uppercase">EPSS Probability</div>
              <div className="mt-1 text-2xl font-semibold text-gray-900">
                {epss ? `${(epss.probability * 100).toFixed(2)}%` : "Not available"}
              </div>
              {epss?.percentile != null && (
                <div className="text-xs text-gray-500">Percentile: {(epss.percentile * 100).toFixed(2)}</div>
              )}
            </div>
            <div className="rounded-lg border border-gray-200 bg-white p-4">
              <div className="text-xs text-gray-500 uppercase">Published / Modified</div>
              <div className="mt-1 text-sm text-gray-900">
                {cve.published_date ? new Date(cve.published_date).toLocaleDateString() : "—"}
              </div>
              <div className="text-xs text-gray-500">
                Modified: {cve.last_modified_date ? new Date(cve.last_modified_date).toLocaleDateString() : "—"}
              </div>
            </div>
          </div>

          {/* CWE */}
          {cweList.length > 0 && (
            <div className="rounded-lg border border-gray-200 bg-white p-4">
              <div className="text-xs text-gray-500 uppercase mb-2">CWE Weakness Types</div>
              <div className="flex flex-wrap gap-2">
                {cweList.map((c) => (
                  <span key={c} className="rounded bg-gray-100 px-2 py-0.5 text-xs font-mono text-gray-700">{c}</span>
                ))}
              </div>
            </div>
          )}

          {/* KEV details */}
          {kev && (
            <div className="rounded-lg border border-red-200 bg-red-50 p-4">
              <div className="text-xs text-red-700 uppercase mb-1">CISA Known Exploited Vulnerability</div>
              {kev.vulnerability_name && <div className="text-sm font-medium text-gray-900">{kev.vulnerability_name}</div>}
              {kev.required_action && <div className="mt-2 text-sm text-gray-700"><strong>Required action:</strong> {kev.required_action}</div>}
              {kev.due_date && <div className="mt-1 text-xs text-gray-600">Due: {new Date(kev.due_date).toLocaleDateString()}</div>}
            </div>
          )}

          {/* References */}
          {refs.length > 0 && (
            <div className="rounded-lg border border-gray-200 bg-white p-4">
              <div className="text-xs text-gray-500 uppercase mb-2">References ({refs.length})</div>
              <ul className="space-y-1 max-h-40 overflow-y-auto">
                {refs.slice(0, 20).map((url, i) => (
                  <li key={i} className="text-sm">
                    <a href={url} target="_blank" rel="noopener noreferrer" className="text-blue-600 hover:underline break-all">
                      {url}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Remediation disclaimer */}
          <div className="rounded-lg border border-gray-200 bg-white p-4">
            <div className="text-xs text-gray-500 uppercase mb-1">Remediation</div>
            <p className="text-sm text-gray-700">
              {kev?.required_action
                ? `Vendor-recommended action: ${kev.required_action}`
                : "No authoritative remediation information available. Refer to the references above for vendor advisories."}
            </p>
          </div>

          <div className="text-xs text-gray-400">
            Last retrieved: {cve.last_retrieved_at ? new Date(cve.last_retrieved_at).toLocaleString() : "—"}
          </div>
        </div>
      ) : null}
    </DashboardShell>
  )
}

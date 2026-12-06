"use client"

import { useCallback, useEffect, useMemo, useState } from "react"
import DashboardShell from "@/components/DashboardShell"
import { api, ApiError } from "@/app/api"
import { useToast } from "@/components/Toast"

type Finding = {
  id: string
  title: string
  description: string | null
  severity: string
  cvss_score: number | null
  cve_id: string | null
  cwe_id: string | null
  affected_asset: string | null
  affected_service: string | null
  port: number | null
  protocol: string | null
  url: string | null
  parameter: string | null
  detection_source: string
  evidence: string | null
  reproduction: string | null
  remediation: string | null
  verification_status: string
  first_detected: string | null
  last_detected: string | null
}

const SEVERITIES = ["critical", "high", "medium", "low", "informational"] as const
const VERIFICATION = ["unverified", "confirmed", "false_positive", "accepted_risk"] as const
const SCANNERS = ["nmap", "nuclei", "zap"] as const

const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-red-100 text-red-800",
  high: "bg-orange-100 text-orange-800",
  medium: "bg-yellow-100 text-yellow-800",
  low: "bg-blue-100 text-blue-800",
  informational: "bg-gray-100 text-gray-700",
}

const VERIFICATION_STYLES: Record<string, string> = {
  unverified: "bg-gray-100 text-gray-700",
  confirmed: "bg-red-100 text-red-800",
  false_positive: "bg-green-100 text-green-700",
  accepted_risk: "bg-purple-100 text-purple-700",
}

export default function VulnerabilitiesPage() {
  const toast = useToast()
  const [findings, setFindings] = useState<Finding[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [selected, setSelected] = useState<Finding | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)

  // Filters
  const [severity, setSeverity] = useState("")
  const [verification, setVerification] = useState("")
  const [scanner, setScanner] = useState("")
  const [cve, setCve] = useState("")
  const [search, setSearch] = useState("")

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const params: Record<string, string> = {}
      if (severity) params.severity = severity
      if (verification) params.verification_status = verification
      if (scanner) params.detection_source = scanner
      if (cve.trim()) params.cve_id = cve.trim()
      if (search.trim()) params.search = search.trim()
      setFindings(await api.findings.list(params))
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Failed to load findings.")
    } finally {
      setLoading(false)
    }
  }, [severity, verification, scanner, cve, search])

  useEffect(() => {
    load()
  }, [load])

  const setVerificationStatus = async (finding: Finding, status: string) => {
    setBusyId(finding.id)
    try {
      await api.findings.verify(finding.id, { verification_status: status })
      toast.success(`Finding marked as ${status.replace("_", " ")}.`)
      // Update in place so the detail view reflects the change without a reload.
      setFindings((prev) =>
        prev.map((f) => (f.id === finding.id ? { ...f, verification_status: status } : f)),
      )
      setSelected((prev) => (prev && prev.id === finding.id ? { ...prev, verification_status: status } : prev))
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : "Could not update the finding.")
    } finally {
      setBusyId(null)
    }
  }

  const hasFilters = severity || verification || scanner || cve.trim() || search.trim()

  return (
    <DashboardShell
      title="Vulnerabilities"
      description="Browse normalized findings with severity, status, scanner, and CVE filters."
    >
      <div className="space-y-4">
        {/* --- Filters --- */}
        <div className="rounded-lg border border-gray-200 bg-white p-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search title / description…"
              className="rounded border border-gray-300 px-3 py-1.5 text-sm sm:col-span-2"
            />
            <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="rounded border border-gray-300 px-3 py-1.5 text-sm capitalize">
              <option value="">All severities</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s} className="capitalize">{s}</option>
              ))}
            </select>
            <select value={verification} onChange={(e) => setVerification(e.target.value)} className="rounded border border-gray-300 px-3 py-1.5 text-sm">
              <option value="">All statuses</option>
              {VERIFICATION.map((s) => (
                <option key={s} value={s}>{s.replace("_", " ")}</option>
              ))}
            </select>
            <select value={scanner} onChange={(e) => setScanner(e.target.value)} className="rounded border border-gray-300 px-3 py-1.5 text-sm">
              <option value="">All scanners</option>
              {SCANNERS.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>
          <div className="mt-3 flex items-center gap-3">
            <input
              value={cve}
              onChange={(e) => setCve(e.target.value)}
              placeholder="CVE ID (e.g. CVE-2021-44228)"
              className="w-64 rounded border border-gray-300 px-3 py-1.5 font-mono text-sm"
            />
            {hasFilters && (
              <button
                type="button"
                onClick={() => {
                  setSeverity(""); setVerification(""); setScanner(""); setCve(""); setSearch("")
                }}
                className="rounded border border-gray-300 px-3 py-1.5 text-sm text-gray-600 hover:bg-gray-50"
              >
                Clear filters
              </button>
            )}
          </div>
        </div>

        {/* --- Error / loading / empty / data --- */}
        {error && (
          <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">
            {error}
          </div>
        )}

        {loading ? (
          <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">Loading findings…</div>
        ) : findings.length === 0 ? (
          <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">
            {hasFilters ? "No findings match the current filters." : "No findings recorded yet. Run a scan to populate this list."}
          </div>
        ) : (
          <div className="rounded-lg border border-gray-200 bg-white">
            <div className="border-b border-gray-200 bg-gray-50 px-4 py-3 text-sm font-medium text-gray-700">
              {findings.length} finding{findings.length === 1 ? "" : "s"}
            </div>
            <table className="w-full text-left">
              <thead className="bg-gray-50">
                <tr>
                  <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Severity</th>
                  <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Title</th>
                  <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Asset / target</th>
                  <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Scanner</th>
                  <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">CVE</th>
                  <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Status</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => setSelected(f)}
                    className="cursor-pointer border-b border-gray-100 hover:bg-gray-50"
                  >
                    <td className="px-4 py-3">
                      <span className={`rounded px-2 py-0.5 text-xs font-medium capitalize ${SEVERITY_STYLES[f.severity] || "bg-gray-100 text-gray-700"}`}>
                        {f.severity}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-sm text-gray-900">{f.title}</td>
                    <td className="px-4 py-3 font-mono text-xs text-gray-600">{f.affected_asset || "—"}</td>
                    <td className="px-4 py-3 text-xs text-gray-600">{f.detection_source}</td>
                    <td className="px-4 py-3 font-mono text-xs text-red-700">{f.cve_id || "—"}</td>
                    <td className="px-4 py-3">
                      <span className={`rounded px-2 py-0.5 text-xs font-medium ${VERIFICATION_STYLES[f.verification_status] || "bg-gray-100 text-gray-700"}`}>
                        {f.verification_status.replace("_", " ")}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* --- Finding detail panel --- */}
      {selected && (
        <FindingDetail
          finding={selected}
          busy={busyId === selected.id}
          onVerify={(status) => setVerificationStatus(selected, status)}
          onClose={() => setSelected(null)}
        />
      )}
    </DashboardShell>
  )
}

function FindingDetail({
  finding,
  busy,
  onVerify,
  onClose,
}: {
  finding: Finding
  busy: boolean
  onVerify: (status: string) => void
  onClose: () => void
}) {
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/40" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <aside className="h-full w-full max-w-2xl overflow-y-auto bg-white p-6 shadow-xl">
        <div className="mb-4 flex items-start justify-between gap-3">
          <h2 className="text-lg font-semibold text-gray-900">{finding.title}</h2>
          <button type="button" onClick={onClose} className="text-gray-400 hover:text-gray-600" aria-label="Close details">✕</button>
        </div>

        <div className="mb-4 flex flex-wrap gap-2">
          <span className={`rounded px-2 py-0.5 text-xs font-medium capitalize ${SEVERITY_STYLES[finding.severity] || "bg-gray-100 text-gray-700"}`}>
            {finding.severity}
          </span>
          <span className={`rounded px-2 py-0.5 text-xs font-medium ${VERIFICATION_STYLES[finding.verification_status] || "bg-gray-100 text-gray-700"}`}>
            {finding.verification_status.replace("_", " ")}
          </span>
          {finding.cvss_score !== null && (
            <span className="rounded bg-gray-100 px-2 py-0.5 text-xs font-medium text-gray-700">CVSS {finding.cvss_score}</span>
          )}
        </div>

        <dl className="space-y-3 text-sm">
          {finding.affected_asset && (
            <div><dt className="font-medium text-gray-700">Affected asset</dt><dd className="font-mono text-gray-600">{finding.affected_asset}</dd></div>
          )}
          {finding.url && (
            <div><dt className="font-medium text-gray-700">URL</dt><dd className="break-all font-mono text-gray-600">{finding.url}</dd></div>
          )}
          {(finding.port !== null || finding.protocol) && (
            <div><dt className="font-medium text-gray-700">Service</dt><dd className="font-mono text-gray-600">{finding.protocol || ""}{finding.port !== null ? `/${finding.port}` : ""}{finding.affected_service ? ` (${finding.affected_service})` : ""}</dd></div>
          )}
          {(finding.cve_id || finding.cwe_id) && (
            <div><dt className="font-medium text-gray-700">Identifiers</dt><dd className="font-mono text-gray-600">{[finding.cve_id, finding.cwe_id].filter(Boolean).join(" · ")}</dd></div>
          )}
          {finding.description && (
            <div><dt className="font-medium text-gray-700">Description</dt><dd className="whitespace-pre-wrap text-gray-600">{finding.description}</dd></div>
          )}
          {finding.evidence && (
            <div>
              <dt className="font-medium text-gray-700">Evidence</dt>
              <dd className="mt-1 max-h-48 overflow-y-auto whitespace-pre-wrap rounded bg-gray-50 p-3 font-mono text-xs text-gray-700">{finding.evidence}</dd>
            </div>
          )}
          {finding.reproduction && (
            <div><dt className="font-medium text-gray-700">Reproduction</dt><dd className="whitespace-pre-wrap text-gray-600">{finding.reproduction}</dd></div>
          )}
          {finding.remediation && (
            <div><dt className="font-medium text-gray-700">Remediation</dt><dd className="whitespace-pre-wrap text-gray-600">{finding.remediation}</dd></div>
          )}
          <div><dt className="font-medium text-gray-700">Last detected</dt><dd className="text-gray-600">{finding.last_detected ? new Date(finding.last_detected).toLocaleString() : "—"}</dd></div>
        </dl>

        <div className="mt-6 border-t border-gray-200 pt-4">
          <p className="mb-2 text-xs font-medium text-gray-700">Set verification status</p>
          <div className="flex flex-wrap gap-2">
            {VERIFICATION.map((s) => (
              <button
                key={s}
                type="button"
                disabled={busy || finding.verification_status === s}
                onClick={() => onVerify(s)}
                className={`rounded px-3 py-1 text-xs font-medium disabled:opacity-50 ${
                  finding.verification_status === s
                    ? "bg-gray-900 text-white"
                    : "border border-gray-300 text-gray-700 hover:bg-gray-50"
                }`}
              >
                {s.replace("_", " ")}
              </button>
            ))}
          </div>
        </div>
      </aside>
    </div>
  )
}
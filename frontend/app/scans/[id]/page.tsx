"use client"

import Link from "next/link"
import { useCallback, useEffect, useState } from "react"
import DashboardShell from "@/components/DashboardShell"
import BackButton from "@/components/BackButton"
import Modal from "@/components/Modal"
import { useToast } from "@/components/Toast"
import { api, getErrorMessage } from "@/app/api"

type ScanJob = {
  id: string
  scanner_type: string
  profile: string
  status: string
  progress_state: string
  created_at: string
  started_at: string | null
  completed_at: string | null
  error_message: string | null
}

type Host = {
  id: string
  address: string
  address_type: string
  hostname: string | null
  hostnames: string[]
  status: string
  state_reason: string | null
  mac_address: string | null
  vendor: string | null
  os_name: string | null
  os_family: string | null
  os_accuracy: number | null
}

type Port = {
  id: string
  host_address: string
  port: number
  protocol: string
  state: string
  service_name: string | null
  product: string | null
  version: string | null
  extra_info: string | null
  detection_method: string | null
}

type Script = {
  id: string
  script_id: string
  host_address: string
  port: number | null
  protocol: string | null
  output: string | null
  security_state: string
  security_relevant: boolean
}

type Finding = {
  id: string
  title: string
  description: string | null
  severity: string
  cve_id: string | null
  cwe_id: string | null
  affected_asset: string | null
  affected_service: string | null
  port: number | null
  protocol: string | null
  evidence: string | null
  remediation: string | null
  verification_status: string
}

type Results = {
  scan_job: ScanJob
  summary: Record<string, any>
  hosts: Host[]
  ports: Port[]
  scripts: Script[]
  findings: Finding[]
}

const STATUS_COLORS: Record<string, string> = {
  pending: "bg-gray-100 text-gray-700",
  queued: "bg-blue-100 text-blue-700",
  running: "bg-yellow-100 text-yellow-700",
  completed: "bg-green-100 text-green-700",
  failed: "bg-red-100 text-red-700",
  cancelled: "bg-purple-100 text-purple-700",
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: "bg-red-100 text-red-800",
  high: "bg-orange-100 text-orange-800",
  medium: "bg-yellow-100 text-yellow-800",
  low: "bg-blue-100 text-blue-800",
  informational: "bg-gray-100 text-gray-700",
}

function formatDate(iso: string | null): string {
  return iso ? new Date(iso).toLocaleString() : "—"
}

export default function NmapScanDetailPage({ params }: { params: { id: string } }) {
  const [results, setResults] = useState<Results | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [tab, setTab] = useState<"hosts" | "ports" | "nse" | "findings">("hosts")
  const [confirmCancel, setConfirmCancel] = useState(false)
  const [cancelBusy, setCancelBusy] = useState(false)
  const [cancelError, setCancelError] = useState<string | null>(null)
  const toast = useToast()

  const load = useCallback(async () => {
    try {
      const data = await api.nmap.results(params.id)
      setResults(data)
      setError(null)
    } catch (e) {
      setError(getErrorMessage(e, "Failed to load scan results."))
    } finally {
      setLoading(false)
    }
  }, [params.id])

  useEffect(() => {
    load()
    const interval = setInterval(load, 7000)
    return () => clearInterval(interval)
  }, [load])

  const cancelScan = async () => {
    setCancelBusy(true)
    setCancelError(null)
    try {
      await api.scans.cancel(params.id)
      toast.success("Cancellation requested. Partial results are preserved.")
      setConfirmCancel(false)
      await load()
    } catch (e) {
      setCancelError(getErrorMessage(e, "Could not cancel the scan."))
    } finally {
      setCancelBusy(false)
    }
  }

  if (loading) {
    return <DashboardShell title="Nmap Scan" description="Loading scan results…" />
  }

  if (error && !results) {
    return (
      <DashboardShell title="Nmap Scan" description="">
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">{error}</div>
        <Link href="/scans" className="mt-4 inline-block text-sm text-blue-600 underline">Back to scans</Link>
      </DashboardShell>
    )
  }

  if (!results) {
    return <DashboardShell title="Nmap Scan" description="No results available." />
  }

  const job = results.scan_job
  const summary = results.summary || {}
  const active = job.status === "running" || job.status === "queued" || job.status === "pending"
  const tabs = [
    { key: "hosts" as const, label: `Hosts (${results.hosts.length})` },
    { key: "ports" as const, label: `Ports (${results.ports.length})` },
    { key: "nse" as const, label: `NSE (${results.scripts.length})` },
    { key: "findings" as const, label: `Findings (${results.findings.length})` },
  ]

  return (
    <DashboardShell
      title={`Nmap Scan · ${job.profile}`}
      description={`Job ${job.id.slice(0, 8)}… · started ${formatDate(job.started_at)}`}
    >
      <div className="space-y-6">
        <BackButton fallbackHref="/scans" />
        {error && (
          <div className="mb-4 rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">{error}</div>
        )}

        <div className="mb-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <StatCard label="Status" value={job.status} />
        <StatCard label="Progress" value={job.progress_state} />
        <StatCard label="Hosts" value={summary.hosts ?? results.hosts.length} />
        <StatCard label="Open ports" value={summary.open_ports ?? "—"} />
        <StatCard label="Findings" value={results.findings.length} />
      </div>

      <div className="mb-6 flex flex-wrap items-center gap-3">
        {active && (
          <button
            onClick={() => { setCancelError(null); setConfirmCancel(true) }}
            className="rounded-md bg-red-600 px-4 py-2 text-sm font-medium text-white hover:bg-red-700"
          >
            Cancel scan
          </button>
        )}
        {job.status === "failed" && job.error_message && (
          <div className="rounded border border-red-200 bg-red-50 p-3 text-xs text-red-700">
            <span className="font-medium">Scan failed.</span> {safeScanError(job.error_message)}
          </div>
        )}
        <Link href="/scans" className="text-sm text-blue-600 underline">Back to scans</Link>
      </div>

      <div className="mb-4 flex flex-wrap gap-2">
        {tabs.map((t) => (
          <button
            key={t.key}
            onClick={() => setTab(t.key)}
            className={`rounded-md px-3 py-1.5 text-sm font-medium ${
              tab === t.key
                ? "bg-gray-900 text-white"
                : "border border-gray-300 bg-white text-gray-700 hover:bg-gray-50"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div className="overflow-x-auto rounded-lg border border-gray-200 bg-white">
        {tab === "hosts" && (
          <table className="w-full text-left">
            <thead className="bg-gray-50">
              <tr>
                <Th>Address</Th><Th>Type</Th><Th>Status</Th><Th>Hostname</Th>
                <Th>MAC</Th><Th>OS detection</Th>
              </tr>
            </thead>
            <tbody>
              {results.hosts.map((h) => (
                <tr key={h.id} className="border-t border-gray-100">
                  <Td><span className="font-mono text-xs">{h.address}</span></Td>
                  <Td>{h.address_type}</Td>
                  <Td>
                    <span className={`inline-block rounded px-2 py-0.5 text-xs font-medium ${h.status === "up" ? "bg-green-100 text-green-700" : "bg-gray-100 text-gray-600"}`}>
                      {h.status}
                    </span>
                  </Td>
                  <Td>
                    {h.hostname || (h.hostnames.length > 0 ? h.hostnames[0] : "—")}
                  </Td>
                  <Td>
                    {h.mac_address ? (
                      <span className="font-mono text-xs">{h.mac_address}{h.vendor ? ` (${h.vendor})` : ""}</span>
                    ) : "—"}
                  </Td>
                  <Td>
                    {h.os_name ? (
                      <span>{h.os_name}{h.os_accuracy != null ? ` (${h.os_accuracy}%)` : ""}</span>
                    ) : "—"}
                  </Td>
                </tr>
              ))}
              {results.hosts.length === 0 && <tr><td colSpan={6} className="px-4 py-6 text-center text-sm text-gray-500">No hosts discovered yet.</td></tr>}
            </tbody>
          </table>
        )}

        {tab === "ports" && (
          <table className="w-full text-left">
            <thead className="bg-gray-50">
              <tr>
                <Th>Host</Th><Th>Port</Th><Th>Proto</Th><Th>State</Th>
                <Th>Service</Th><Th>Product / version</Th>
              </tr>
            </thead>
            <tbody>
              {results.ports.map((p) => (
                <tr key={p.id} className="border-t border-gray-100">
                  <Td><span className="font-mono text-xs">{p.host_address}</span></Td>
                  <Td><span className="font-mono text-xs">{p.port}</span></Td>
                  <Td>{p.protocol}</Td>
                  <Td>
                    <span className={`inline-block rounded px-2 py-0.5 text-xs font-medium ${p.state === "open" ? "bg-green-100 text-green-700" : p.state === "filtered" ? "bg-yellow-100 text-yellow-700" : "bg-gray-100 text-gray-600"}`}>
                      {p.state}
                    </span>
                  </Td>
                  <Td>{p.service_name || "—"}</Td>
                  <Td>{p.product ? `${p.product}${p.version ? ` ${p.version}` : ""}` : "—"}</Td>
                </tr>
              ))}
              {results.ports.length === 0 && <tr><td colSpan={6} className="px-4 py-6 text-center text-sm text-gray-500">No port results yet.</td></tr>}
            </tbody>
          </table>
        )}

        {tab === "nse" && (
          <div className="divide-y divide-gray-100">
            {results.scripts.map((s) => (
              <div key={s.id} className="p-4">
                <div className="mb-1 flex flex-wrap items-center gap-2">
                  <span className="font-mono text-sm font-medium text-gray-900">{s.script_id}</span>
                  <span className="text-xs text-gray-500">
                    {s.host_address}{s.port != null ? `:${s.port}/${s.protocol}` : " (host)"}
                  </span>
                  <span className={`rounded px-2 py-0.5 text-xs font-medium ${s.security_relevant ? "bg-orange-100 text-orange-700" : "bg-gray-100 text-gray-600"}`}>
                    {s.security_state}
                  </span>
                </div>
                {s.output && (
                  <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded bg-gray-50 p-2 text-xs text-gray-800">{s.output}</pre>
                )}
              </div>
            ))}
            {results.scripts.length === 0 && (
              <p className="p-6 text-center text-sm text-gray-500">No NSE script results. Select an NSE profile when starting a scan.</p>
            )}
          </div>
        )}

        {tab === "findings" && (
          <div className="divide-y divide-gray-100">
            {results.findings.map((f) => (
              <div key={f.id} className="p-4">
                <div className="mb-2 flex flex-wrap items-center gap-2">
                  <span className={`rounded px-2 py-0.5 text-xs font-bold uppercase ${SEVERITY_COLORS[f.severity] || "bg-gray-100 text-gray-700"}`}>
                    {f.severity}
                  </span>
                  <span className="font-medium text-gray-900">{f.title}</span>
                  <span className="rounded bg-blue-50 px-2 py-0.5 text-xs text-blue-700">{f.verification_status}</span>
                </div>
                <div className="mb-2 text-xs text-gray-600">
                  {f.affected_asset}{f.port != null ? ` · ${f.port}/${f.protocol}` : ""}
                  {f.affected_service ? ` · ${f.affected_service}` : ""}
                </div>
                {f.description && <p className="mb-2 text-sm text-gray-700">{f.description}</p>}
                {(f.cve_id || f.cwe_id) && (
                  <div className="mb-2 flex flex-wrap gap-2 text-xs">
                    {f.cve_id && <span className="rounded bg-red-50 px-2 py-0.5 font-mono text-red-700">{f.cve_id}</span>}
                    {f.cwe_id && <span className="rounded bg-purple-50 px-2 py-0.5 font-mono text-purple-700">{f.cwe_id}</span>}
                  </div>
                )}
                {f.evidence && (
                  <details className="mb-2">
                    <summary className="cursor-pointer text-xs text-blue-600">Evidence</summary>
                    <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap rounded bg-gray-50 p-2 text-xs text-gray-800">{f.evidence}</pre>
                  </details>
                )}
                {f.remediation && (
                  <p className="text-xs text-gray-600"><span className="font-medium">Remediation:</span> {f.remediation}</p>
                )}
              </div>
            ))}
            {results.findings.length === 0 && (
              <p className="p-6 text-center text-sm text-gray-500">
                No security findings. Open ports and services are recorded as observations, not vulnerabilities.
              </p>
            )}
          </div>
        )}
      </div>
      </div>

      <Modal
        open={confirmCancel}
        title="Cancel this scan?"
        description="The Nmap scan will be stopped gracefully and partial results are preserved. This cannot be undone."
        confirmLabel="Cancel scan"
        danger
        busy={cancelBusy}
        error={cancelError}
        onConfirm={cancelScan}
        onClose={() => { if (!cancelBusy) { setConfirmCancel(false); setCancelError(null) } }}
      />
    </DashboardShell>
  )
}

/** Reduce stored scanner diagnostics to a short, user-safe explanation. */
function safeScanError(raw: string): string {
  const text = raw.trim()
  if (!text) return "The scanner did not return a reason."
  if (/traceback|exception|sqlalchemy|stack trace|\/app\/|\/tmp\/|redis:\/\/|celery|psycopg|connection refused|timeout/i.test(text)) {
    return "The scanner reported an internal error while running. Check the application logs for details."
  }
  return text.length > 240 ? `${text.slice(0, 240)}…` : text
}

function StatCard({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="rounded-lg border border-gray-200 bg-white p-3">
      <div className="text-xs font-medium text-gray-500">{label}</div>
      <div className="mt-1 truncate text-lg font-semibold text-gray-900">{value}</div>
    </div>
  )
}

function Th({ children }: { children: React.ReactNode }) {
  return (
    <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">{children}</th>
  )
}

function Td({ children }: { children: React.ReactNode }) {
  return <td className="px-4 py-3 text-sm text-gray-700">{children}</td>
}

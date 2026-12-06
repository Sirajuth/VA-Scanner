"use client"

import { useCallback, useEffect, useState } from "react"
import DashboardShell from "@/components/DashboardShell"
import ScannerStatusBadge from "@/components/ScannerStatusBadge"
import { api, ApiError } from "@/app/api"

type Health = {
  ok?: boolean
  message?: string | null
  version?: string | null
  status?: string | null
  details?: Record<string, unknown>
}

type ProviderStatus = {
  record_count: number
  is_running: boolean
  last_success: string | null
  last_attempt: string | null
  last_attempt_status: string | null
}

/**
 * Shows the ACTUAL integration status of each configured provider (three scanner
 * engines + three intelligence providers), derived from live health/sync APIs.
 * Never claims an integration is connected unless a real probe or sync record
 * confirms it, and no phase-based placeholder text is shown.
 */
export default function IntegrationsPage() {
  const [nmap, setNmap] = useState<Health | null>(null)
  const [nuclei, setNuclei] = useState<Health | null>(null)
  const [zap, setZap] = useState<Health | null>(null)
  const [providers, setProviders] = useState<{ nvd: ProviderStatus; kev: ProviderStatus; epss: ProviderStatus } | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    // Each integration is probed independently so one slow/failing provider
    // never prevents the others from reporting.
    const [n, nu, z, intel] = await Promise.all([
      api.nmap.health().catch(() => null),
      api.nuclei.health().catch(() => null),
      api.zap.health().catch(() => null),
      api.intelligence.status().catch(() => null),
    ])
    setNmap(n)
    setNuclei(nu)
    setZap(z)
    setProviders(intel)
    if (!n && !nu && !z && !intel) {
      setError("Unable to reach any integration. Check that the platform services are running.")
    }
    setLoading(false)
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const fmtDate = (d: string | null) => (d ? new Date(d).toLocaleString() : "Never")

  return (
    <DashboardShell
      title="Integrations"
      description="Live status of scanner engines and vulnerability intelligence providers."
    >
      <div className="space-y-6">
        {error && (
          <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">
            {error}
          </div>
        )}

        {loading ? (
          <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">Checking integrations…</div>
        ) : (
          <>
            {/* --- Scanner engines --- */}
            <section className="rounded-lg border border-gray-200 bg-white">
              <div className="border-b border-gray-200 bg-gray-50 px-5 py-3">
                <h3 className="text-sm font-semibold text-gray-900">Scanner Engines</h3>
                <p className="mt-0.5 text-xs text-gray-500">
                  Each engine runs in its own worker; status reflects a live health probe.
                </p>
              </div>
              <ul className="divide-y divide-gray-100">
                <ScannerRow label="Nmap" description="Host and network discovery / service enumeration." health={nmap} />
                <ScannerRow label="Nuclei" description="Template-based vulnerability scanning." health={nuclei} />
                <ScannerRow label="OWASP ZAP" description="Dynamic application security testing (DAST)." health={zap} />
              </ul>
            </section>

            {/* --- Intelligence providers --- */}
            <section className="rounded-lg border border-gray-200 bg-white">
              <div className="border-b border-gray-200 bg-gray-50 px-5 py-3">
                <h3 className="text-sm font-semibold text-gray-900">Vulnerability Intelligence</h3>
                <p className="mt-0.5 text-xs text-gray-500">
                  Enrich findings with CVE, KEV, and EPSS data.
                </p>
              </div>
              {providers ? (
                <ul className="divide-y divide-gray-100">
                  <ProviderRow
                    name="NVD"
                    description="National Vulnerability Database CVE feed."
                    status={providers.nvd}
                  />
                  <ProviderRow
                    name="CISA KEV"
                    description="Known Exploited Vulnerabilities catalog."
                    status={providers.kev}
                  />
                  <ProviderRow
                    name="FIRST EPSS"
                    description="Exploit Prediction Scoring System."
                    status={providers.epss}
                  />
                </ul>
              ) : (
                <p className="p-5 text-sm text-gray-500">Intelligence provider status is unavailable.</p>
              )}
            </section>
          </>
        )}
      </div>
    </DashboardShell>
  )
}

function ScannerRow({ label, description, health }: { label: string; description: string; health: Health | null }) {
  const state = !health
    ? "unknown"
    : (health.status as string) || (health.ok ? "available" : "unknown")
  const stateText =
    state === "available" ? "Available" : state === "unavailable" ? "Unavailable" : state === "checking" ? "Checking…" : "Status unknown"
  const detail = health?.details as Record<string, unknown> | undefined
  return (
    <li className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
      <div className="min-w-0">
        <div className="text-sm font-medium text-gray-900">{label}</div>
        <div className="text-xs text-gray-500">{description}</div>
        {detail?.nse_script_count !== undefined && (
          <div className="mt-0.5 text-xs text-gray-400">{String(detail.nse_script_count)} NSE scripts installed</div>
        )}
        {detail?.template_count !== undefined && (
          <div className="mt-0.5 text-xs text-gray-400">{String(detail.template_count)} templates loaded</div>
        )}
      </div>
      <div className="flex items-center gap-3">
        <span className={`rounded px-2 py-0.5 text-xs font-medium ${state === "available" ? "bg-green-100 text-green-700" : state === "unavailable" ? "bg-red-100 text-red-700" : "bg-yellow-100 text-yellow-800"}`}>
          {stateText}
        </span>
        <ScannerStatusBadge scannerLabel={label} health={health} />
      </div>
    </li>
  )
}

function ProviderRow({ name, description, status }: { name: string; description: string; status: ProviderStatus }) {
  const stateText = status.is_running
    ? "Syncing"
    : status.last_attempt_status === "failed"
      ? "Last sync failed"
      : status.last_success
        ? "Connected"
        : "Not synced"
  const stateStyle = status.is_running
    ? "bg-blue-100 text-blue-700"
    : status.last_attempt_status === "failed"
      ? "bg-red-100 text-red-700"
      : status.last_success
        ? "bg-green-100 text-green-700"
        : "bg-gray-100 text-gray-700"
  return (
    <li className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
      <div>
        <div className="text-sm font-medium text-gray-900">{name}</div>
        <div className="text-xs text-gray-500">{description}</div>
        <div className="mt-0.5 text-xs text-gray-400">
          {status.record_count} records · last success {status.last_success ? new Date(status.last_success).toLocaleString() : "Never"}
        </div>
      </div>
      <span className={`rounded px-2 py-0.5 text-xs font-medium ${stateStyle}`}>{stateText}</span>
    </li>
  )
}
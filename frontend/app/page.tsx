"use client"

import Link from "next/link"
import { useCallback, useEffect, useState } from "react"
import Sidebar from "@/components/Sidebar"
import Topbar from "@/components/Topbar"
import HealthStatus from "@/components/HealthStatus"
import { api, ApiError } from "@/app/api"

type Dashboard = {
  assets: { total: number }
  campaigns: { total: number }
  jobs: {
    total: number; pending: number; queued: number; running: number;
    completed: number; failed: number; cancelled: number;
  }
  findings: { total: number; severity: Record<string, number> }
  recent_jobs: Array<{
    id: string; scanner_type: string; scanner_label: string; status: string;
    display_name: string | null; target: string | null; progress_state: string;
    created_at: string | null;
  }>
  recent_campaigns: Array<{
    id: string; name: string; assessment_type: string; status: string;
    target_count: number; created_at: string | null;
  }>
  trend: Array<{ date: string; scans: number; findings: number }>
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"] as const

const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-red-100 text-red-800",
  high: "bg-orange-100 text-orange-800",
  medium: "bg-yellow-100 text-yellow-800",
  low: "bg-blue-100 text-blue-800",
  informational: "bg-gray-100 text-gray-700",
}

const JOB_STATUS_STYLES: Record<string, string> = {
  pending: "bg-gray-100 text-gray-700",
  queued: "bg-blue-100 text-blue-700",
  running: "bg-yellow-100 text-yellow-700",
  completed: "bg-green-100 text-green-700",
  failed: "bg-red-100 text-red-700",
  cancelled: "bg-purple-100 text-purple-700",
}

const CAMPAIGN_STATUS_STYLES: Record<string, string> = {
  draft: "bg-gray-100 text-gray-700",
  queued: "bg-blue-100 text-blue-700",
  running: "bg-yellow-100 text-yellow-700",
  completed: "bg-green-100 text-green-700",
  failed: "bg-red-100 text-red-700",
  cancelled: "bg-purple-100 text-purple-700",
}

function formatDate(iso: string | null): string {
  return iso ? new Date(iso).toLocaleString() : "—"
}

export default function DashboardPage() {
  const [data, setData] = useState<Dashboard | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setError(null)
    try {
      setData(await api.dashboard())
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Failed to load dashboard data.")
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const maxTrend = data
    ? Math.max(1, ...data.trend.map((t) => Math.max(t.scans, t.findings)))
    : 1

  return (
    <div className="flex h-screen min-h-0 overflow-hidden">
      <Sidebar />
      <div className="flex h-full min-w-0 flex-1 flex-col">
        <Topbar />
        <main className="min-h-0 min-w-0 flex-1 overflow-y-auto p-4 sm:p-6">
          <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-2xl font-semibold text-gray-900">Dashboard</h2>
              <p className="mt-1 text-sm text-gray-600">
                Operational overview of assets, assessments, scans and findings.
              </p>
            </div>
            <Link
              href="/assessment/new"
              className="inline-flex items-center gap-2 rounded-md bg-green-600 px-4 py-2 text-sm font-medium text-white hover:bg-green-700"
            >
              + New Assessment
            </Link>
          </div>

          {error && (
            <div
              role="alert"
              className="mb-6 rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700"
            >
              <p className="font-medium">{error}</p>
              <button
                type="button"
                onClick={load}
                className="mt-2 rounded border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 hover:bg-red-50"
              >
                Retry
              </button>
            </div>
          )}

          {loading ? (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              {[...Array(4)].map((_, i) => (
                <div key={i} className="h-24 animate-pulse rounded-lg border border-gray-200 bg-white" />
              ))}
            </div>
          ) : data ? (
            <div className="space-y-6">
              {/* --- Headline metrics --- */}
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <Link href="/assets" className="rounded-lg border border-gray-200 bg-white p-5 hover:border-gray-300">
                  <div className="text-sm font-medium text-gray-500">Total Assets</div>
                  <div className="mt-2 text-3xl font-semibold text-gray-900">{data.assets.total}</div>
                </Link>
                <Link href="/campaigns" className="rounded-lg border border-gray-200 bg-white p-5 hover:border-gray-300">
                  <div className="text-sm font-medium text-gray-500">Total Campaigns</div>
                  <div className="mt-2 text-3xl font-semibold text-gray-900">{data.campaigns.total}</div>
                </Link>
                <Link href="/queue" className="rounded-lg border border-gray-200 bg-white p-5 hover:border-gray-300">
                  <div className="text-sm font-medium text-gray-500">Total Scan Jobs</div>
                  <div className="mt-2 text-3xl font-semibold text-gray-900">{data.jobs.total}</div>
                </Link>
                <Link href="/vulnerabilities" className="rounded-lg border border-gray-200 bg-white p-5 hover:border-gray-300">
                  <div className="text-sm font-medium text-gray-500">Total Findings</div>
                  <div className="mt-2 text-3xl font-semibold text-gray-900">{data.findings.total}</div>
                </Link>
              </div>

              {/* --- Scan status breakdown --- */}
              <section className="rounded-lg border border-gray-200 bg-white p-5">
                <h3 className="mb-3 text-sm font-semibold uppercase tracking-wide text-gray-500">Scan Status</h3>
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                  {(
                    [
                      ["Completed", data.jobs.completed],
                      ["Running", data.jobs.running],
                      ["Queued", data.jobs.queued],
                      ["Failed", data.jobs.failed],
                      ["Pending", data.jobs.pending],
                      ["Cancelled", data.jobs.cancelled],
                    ] as Array<[string, number]>
                  ).map(([label, value]) => (
                    <div key={label} className="rounded-md border border-gray-100 bg-gray-50 p-3">
                      <div className="text-xs font-medium text-gray-500">{label}</div>
                      <div className="mt-1 text-2xl font-semibold text-gray-900">{value}</div>
                    </div>
                  ))}
                </div>
              </section>

              {/* --- Severity distribution --- */}
              <section className="rounded-lg border border-gray-200 bg-white p-5">
                <h3 className="mb-3 text-sm font-semibold uppercase tracking-wide text-gray-500">
                  Finding Severity
                </h3>
                {data.findings.total === 0 ? (
                  <p className="text-sm text-gray-500">
                    No findings recorded yet. Findings appear after a scan completes.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {SEVERITY_ORDER.map((sev) => {
                      const count = data.findings.severity[sev] ?? 0
                      const pct = data.findings.total
                        ? Math.round((count / data.findings.total) * 100)
                        : 0
                      return (
                        <div key={sev} className="flex items-center gap-3">
                          <span className={`w-28 shrink-0 rounded px-2 py-0.5 text-center text-xs font-medium capitalize ${SEVERITY_STYLES[sev]}`}>
                            {sev}
                          </span>
                          <div className="h-2 flex-1 rounded-full bg-gray-100">
                            <div
                              className="h-2 rounded-full bg-gray-400"
                              style={{ width: `${pct}%` }}
                              aria-hidden="true"
                            />
                          </div>
                          <span className="w-16 shrink-0 text-right text-sm font-medium text-gray-700">
                            {count}
                          </span>
                        </div>
                      )
                    })}
                  </div>
                )}
              </section>

              {/* --- Trend (real timestamps) --- */}
              <section className="rounded-lg border border-gray-200 bg-white p-5">
                <h3 className="mb-1 text-sm font-semibold uppercase tracking-wide text-gray-500">
                  Activity (last 14 days)
                </h3>
                <p className="mb-4 text-xs text-gray-500">
                  Scans started and findings recorded per day.
                </p>
                <div className="flex h-36 items-end gap-1.5" role="img" aria-label="Daily scan and finding counts">
                  {data.trend.map((t) => (
                    <div key={t.date} className="flex flex-1 flex-col items-center justify-end gap-1">
                      <div className="flex w-full items-end justify-center gap-0.5" style={{ height: "100px" }}>
                        <div
                          title={`${t.scans} scans on ${t.date}`}
                          className="w-1/2 max-w-[14px] rounded-t bg-blue-400"
                          style={{ height: `${(t.scans / maxTrend) * 100}%`, minHeight: t.scans ? 2 : 0 }}
                        />
                        <div
                          title={`${t.findings} findings on ${t.date}`}
                          className="w-1/2 max-w-[14px] rounded-t bg-orange-400"
                          style={{ height: `${(t.findings / maxTrend) * 100}%`, minHeight: t.findings ? 2 : 0 }}
                        />
                      </div>
                      <span className="text-[10px] text-gray-400">{t.date.slice(5)}</span>
                    </div>
                  ))}
                </div>
                <div className="mt-3 flex gap-4 text-xs text-gray-600">
                  <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-blue-400" /> Scans</span>
                  <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-orange-400" /> Findings</span>
                </div>
              </section>

              {/* --- Recent activity + campaigns --- */}
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <section className="rounded-lg border border-gray-200 bg-white">
                  <div className="flex items-center justify-between border-b border-gray-200 px-5 py-3">
                    <h3 className="text-sm font-semibold uppercase tracking-wide text-gray-500">Recent Scans</h3>
                    <Link href="/queue" className="text-xs text-blue-600 hover:underline">View queue →</Link>
                  </div>
                  {data.recent_jobs.length === 0 ? (
                    <p className="p-5 text-sm text-gray-500">No scans yet.</p>
                  ) : (
                    <ul className="divide-y divide-gray-100">
                      {data.recent_jobs.map((j) => (
                        <li key={j.id}>
                          <Link href={`/assessment/${j.id}`} className="block px-5 py-3 hover:bg-gray-50">
                            <div className="flex items-center justify-between gap-3">
                              <span className="truncate text-sm font-medium text-gray-900">
                                {j.display_name || j.target || j.scanner_label}
                              </span>
                              <span className={`shrink-0 rounded px-2 py-0.5 text-xs font-medium ${JOB_STATUS_STYLES[j.status] || "bg-gray-100 text-gray-700"}`}>
                                {j.status}
                              </span>
                            </div>
                            <div className="mt-1 flex items-center justify-between text-xs text-gray-500">
                              <span>{j.scanner_label}{j.target ? ` · ${j.target}` : ""}</span>
                              <span>{formatDate(j.created_at)}</span>
                            </div>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>

                <section className="rounded-lg border border-gray-200 bg-white">
                  <div className="flex items-center justify-between border-b border-gray-200 px-5 py-3">
                    <h3 className="text-sm font-semibold uppercase tracking-wide text-gray-500">Recent Campaigns</h3>
                    <Link href="/campaigns" className="text-xs text-blue-600 hover:underline">View all →</Link>
                  </div>
                  {data.recent_campaigns.length === 0 ? (
                    <p className="p-5 text-sm text-gray-500">No campaigns yet.</p>
                  ) : (
                    <ul className="divide-y divide-gray-100">
                      {data.recent_campaigns.map((c) => (
                        <li key={c.id}>
                          <Link href={`/campaigns/${c.id}`} className="block px-5 py-3 hover:bg-gray-50">
                            <div className="flex items-center justify-between gap-3">
                              <span className="truncate text-sm font-medium text-gray-900">{c.name}</span>
                              <span className={`shrink-0 rounded px-2 py-0.5 text-xs font-medium ${CAMPAIGN_STATUS_STYLES[c.status] || "bg-gray-100 text-gray-700"}`}>
                                {c.status}
                              </span>
                            </div>
                            <div className="mt-1 flex items-center justify-between text-xs text-gray-500">
                              <span className="capitalize">{c.assessment_type.replace("_", " ")} · {c.target_count} target{c.target_count === 1 ? "" : "s"}</span>
                              <span>{formatDate(c.created_at)}</span>
                            </div>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
              </div>

              {/* --- System health (existing component) --- */}
              <HealthStatus />
            </div>
          ) : null}
        </main>
      </div>
    </div>
  )
}
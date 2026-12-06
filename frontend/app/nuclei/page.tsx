"use client"

import Link from "next/link"
import { useCallback, useEffect, useState } from "react"
import DashboardShell from "@/components/DashboardShell"
import ScannerStatusBadge from "@/components/ScannerStatusBadge"
import { api } from "@/app/api"

type ScanJob = {
  id: string
  scanner_type: string
  scanner_label?: string | null
  display_name?: string | null
  target?: string | null
  profile: string
  status: string
  progress_state: string
  created_at: string
  started_at: string | null
  completed_at: string | null
  error_message: string | null
}

const STATUS_COLORS: Record<string, string> = {
  pending: "bg-gray-100 text-gray-700",
  queued: "bg-blue-100 text-blue-700",
  running: "bg-yellow-100 text-yellow-700",
  completed: "bg-green-100 text-green-700",
  failed: "bg-red-100 text-red-700",
  cancelled: "bg-purple-100 text-purple-700",
}

function formatDate(iso: string | null): string {
  return iso ? new Date(iso).toLocaleString() : "—"
}

export default function NucleiScansPage() {
  const [jobs, setJobs] = useState<ScanJob[]>([])
  const [health, setHealth] = useState<any>(null)
  const [templates, setTemplates] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      // Health and template status are optional; only the job list is required
      // to render the page, so a slow probe can never block it.
      const [jobsResult, healthResult, templatesResult] = await Promise.all([
        api.scans.list({ scanner_type: "nuclei" }),
        api.nuclei.health().catch(() => null),
        api.nuclei.templatesStatus().catch(() => null),
      ])
      setJobs(jobsResult)
      setHealth(healthResult)
      setTemplates(templatesResult)
      setError(null)
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load Nuclei scans.")
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
    const interval = setInterval(load, 7000)
    return () => clearInterval(interval)
  }, [load])

  return (
    <DashboardShell
      title="Nuclei Scans"
      description="Template-based web and infrastructure vulnerability assessments executed by the Nuclei scanner worker."
    >
      {error && (
        <div className="mb-4 rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">
          {error}
        </div>
      )}

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <Link
          href="/nuclei/new"
          className="rounded-md bg-gray-900 px-4 py-2 text-sm font-medium text-white hover:bg-gray-800"
        >
          New Nuclei Scan
        </Link>
        <ScannerStatusBadge scannerLabel="Nuclei" health={health} />
        {templates && (
          <span className="text-xs text-gray-500">
            {templates.template_count} templates · dir{" "}
            {templates.available ? "available" : "missing"}
          </span>
        )}
      </div>

      {loading ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">
          Loading scans…
        </div>
      ) : jobs.length === 0 ? (
        <div className="rounded-lg border border-gray-200 bg-white p-8 text-center text-gray-500">
          No Nuclei scans yet. Start one from{" "}
          <Link className="text-blue-600 underline" href="/nuclei/new">
            New Nuclei Scan
          </Link>
          .
        </div>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-gray-200 bg-white">
          <table className="w-full text-left">
            <thead className="bg-gray-50">
              <tr>
                <Th>Scan job</Th>
                <Th>Profile</Th>
                <Th>Status</Th>
                <Th>Progress</Th>
                <Th>Started</Th>
                <Th>Completed</Th>
              </tr>
            </thead>
            <tbody>
              {jobs.map((job) => (
                <tr key={job.id} className="border-t border-gray-100 hover:bg-gray-50">
                  <Td>
                    <Link href={`/assessment/${job.id}`} className="block max-w-xs truncate text-xs text-blue-600 hover:underline">
                      {job.display_name || job.id}
                    </Link>
                    <span className="block font-mono text-[10px] text-gray-400">{job.target || "—"}</span>
                  </Td>
                  <Td>{job.profile}</Td>
                  <Td>
                    <span
                      className={`inline-block rounded px-2 py-0.5 text-xs font-medium ${
                        STATUS_COLORS[job.status] || "bg-gray-100"
                      }`}
                    >
                      {job.status}
                    </span>
                    {job.error_message && job.status === "failed" && (
                      <div
                        className="mt-1 max-w-xs truncate text-xs text-red-600"
                        title="Scan failed"
                      >
                        Scan failed
                      </div>
                    )}
                  </Td>
                  <Td>
                    <span className="text-xs text-gray-600">{job.progress_state}</span>
                  </Td>
                  <Td>
                    <span className="text-xs text-gray-600">{formatDate(job.started_at)}</span>
                  </Td>
                  <Td>
                    <span className="text-xs text-gray-600">
                      {formatDate(job.completed_at)}
                    </span>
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

function Th({ children }: { children: React.ReactNode }) {
  return (
    <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">
      {children}
    </th>
  )
}

function Td({ children }: { children: React.ReactNode }) {
  return <td className="px-4 py-3">{children}</td>
}
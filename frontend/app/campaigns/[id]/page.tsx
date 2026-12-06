"use client"

import Link from "next/link"
import { useCallback, useEffect, useState } from "react"
import { api, getErrorMessage } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"
import BackButton from "@/components/BackButton"
import Modal from "@/components/Modal"
import { useToast } from "@/components/Toast"
import BulkTargetInput from "@/components/BulkTargetInput"

type Campaign = {
  id: string
  name: string
  assessment_type: string
  status: string
  target_count: number
  description?: string | null
  started_at?: string | null
  completed_at?: string | null
}

type Target = {
  id: string
  campaign_id: string
  title: string
  target: string
  status: string
  position: number
  created_at: string
}

type ProgressDetail = {
  campaign_name: string
  status: string
  total_targets: number
    completed_targets: number
  total_jobs: number
  progress_percent: number
  status_counts: Record<string, number>
  targets: Array<{
    target_id: string
    title: string
    target: string
    target_type: string
    status: string
    total_jobs: number
    finished_jobs: number
    completed: number
    failed: number
    cancelled: number
    active: number
    progress_percent: number
    jobs: Array<{
      id: string
      scanner_type: string
      scanner_label: string
      status: string
      progress_state: string
      display_name: string
    }>
  }>
}

const STATUS_COLORS: Record<string, string> = {
  completed: "bg-green-100 text-green-700",
  running: "bg-blue-100 text-blue-700",
  queued: "bg-yellow-100 text-yellow-700",
  failed: "bg-red-100 text-red-700",
  cancelled: "bg-gray-100 text-gray-700",
  draft: "bg-gray-100 text-gray-700",
  pending: "bg-gray-100 text-gray-700",
}

/** One example line per assessment type so users see valid input shape. */
const BULK_PLACEHOLDER: Record<string, string> = {
  combined: '"TESTDEV01":"10.2.1.15"\n"WEBAPP01":"https://example.test"\n"OFFICE-NETWORK":"10.0.0.0/24"',
  host_network: '"TESTDEV01":"10.2.1.15"\n"OFFICE-NETWORK":"10.0.0.0/24"',
  web_application: '"WEBAPP01":"https://example.test"\n"PUBLIC-WEBSITE":"https://company.co.id"',
}

export default function CampaignDetailPage({ params }: { params: { id: string } }) {
  const toast = useToast()
  const [campaign, setCampaign] = useState<Campaign | null>(null)
  const [targets, setTargets] = useState<Target[]>([])
  const [progress, setProgress] = useState<ProgressDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [bulkInput, setBulkInput] = useState("")
  const [adding, setAdding] = useState(false)
  const [running, setRunning] = useState(false)
  // Pending destructive action (remove target / cancel campaign).
  const [confirm, setConfirm] = useState<
    { kind: "remove-target"; targetId: string; name: string } | { kind: "cancel-campaign" } | null
  >(null)
  const [confirmBusy, setConfirmBusy] = useState(false)
  const [confirmError, setConfirmError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setError(null)
    try {
      const [c, t, p] = await Promise.all([
        api.campaigns.get(params.id),
        api.campaignTargets.list(params.id),
        api.scans.campaignProgressDetail(params.id),
      ])
      setCampaign(c)
      setTargets((t as { items: Target[] }).items)
      setProgress(p)
    } catch (e) {
      setError(getErrorMessage(e, "Failed to load campaign."))
    } finally {
      setLoading(false)
    }
  }, [params.id])

  useEffect(() => {
    load()
  }, [load])

  const isActive = campaign && ["running", "queued"].includes(campaign.status)

  useEffect(() => {
    if (!isActive) return
    const interval = setInterval(load, 5000)
    return () => clearInterval(interval)
  }, [isActive, load])

  const closeConfirm = () => {
    setConfirm(null)
    setConfirmError(null)
    setConfirmBusy(false)
  }

  /**
   * Validate the bulk textarea server-side (syntax + assessment-type + canonical
   * duplicate rules). Errors are shown per line; the textarea is never cleared on
   * failure so the user can fix just the offending lines.
   */
  const validateBulkInput = useCallback(async (input: string) => {
    if (!input.trim()) {
      return {
        valid: false,
        parsed: [],
        errors: [{ line: 0, input: "", message: "Enter at least one target." }],
      }
    }
    try {
      return await api.campaignTargets.bulkValidate(params.id, input)
    } catch (e) {
      return {
        valid: false,
        parsed: [],
        errors: [{ line: 0, input: "", message: getErrorMessage(e, "Validation failed.") }],
      }
    }
  }, [params.id])

  const addBulkTargets = async (e: React.FormEvent) => {
    e.preventDefault()
    setAdding(true)
    try {
      const validation = await validateBulkInput(bulkInput)
      if (!validation.valid || validation.parsed.length === 0) return
      const res = await api.campaignTargets.bulkAdd(params.id, bulkInput)
      toast.success(`Added ${res.created} target${res.created === 1 ? "" : "s"}.`)
      setBulkInput("")
      await load()
    } catch (e) {
      toast.error(getErrorMessage(e, "Could not add targets."))
    } finally {
      setAdding(false)
    }
  }

  const runCampaign = async () => {
    setRunning(true)
    try {
      const res = await api.scans.startCampaign(params.id, {
        scanner_type: "combined",
        profile: "quick",
        authorization_acknowledged: true,
      })
      toast.success(
        `Campaign queued: ${res.jobs_created ?? 0} scan job${(res.jobs_created ?? 0) === 1 ? "" : "s"} created across all targets.`,
      )
      await load()
    } catch (e) {
      toast.error(getErrorMessage(e, "Could not start the campaign."))
    } finally {
      setRunning(false)
    }
  }

  const handleConfirm = async () => {
    if (!confirm) return
    setConfirmBusy(true)
    setConfirmError(null)
    try {
      if (confirm.kind === "remove-target") {
        await api.campaignTargets.remove(params.id, confirm.targetId)
        toast.success("Target removed.")
      } else {
        await api.scans.cancelCampaign(params.id)
        toast.success("Campaign cancellation requested.")
      }
      closeConfirm()
      await load()
    } catch (e) {
      setConfirmError(getErrorMessage(e, "The action could not be completed."))
      setConfirmBusy(false)
    }
  }

  if (loading) {
    return <DashboardShell title="Campaign" description="Loading…" />
  }
  if (!campaign) {
    return (
      <DashboardShell title="Campaign" description="">
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">
          {error || "Campaign not found."}
        </div>
      </DashboardShell>
    )
  }

  const canRun = ["draft", "cancelled"].includes(campaign.status)
  const canCancel = ["queued", "running"].includes(campaign.status)

  return (
    <DashboardShell
      title={campaign.name}
      description={campaign.description || `${campaign.assessment_type.replace("_", " ")} campaign`}
    >
      <div className="space-y-6">
        <BackButton fallbackHref="/campaigns" />

        {error && (
          <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">
            {error}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <span className={`rounded px-2 py-0.5 text-xs font-medium ${STATUS_COLORS[campaign.status] || "bg-gray-100 text-gray-700"}`}>
              {campaign.status}
            </span>
            <span className="text-sm text-gray-500">
              {campaign.target_count} target{campaign.target_count === 1 ? "" : "s"}
            </span>
          </div>
          <div className="flex gap-2">
            {canRun && (
              <button
                onClick={runCampaign}
                disabled={running || campaign.target_count === 0}
                className="rounded bg-green-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-green-700 disabled:opacity-50"
              >
                {running ? "Starting…" : "Run Campaign"}
              </button>
            )}
            {canCancel && (
              <button
                onClick={() => setConfirm({ kind: "cancel-campaign" })}
                className="rounded bg-red-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-red-700"
              >
                Cancel Campaign
              </button>
            )}
          </div>
        </div>

        {progress && progress.total_jobs > 0 && (
          <div className="rounded-lg border border-gray-200 bg-white p-4">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-sm font-medium text-gray-700">Campaign progress</span>
              <span className="text-sm text-gray-500">{progress.progress_percent}%</span>
            </div>
            <div className="mb-3 h-2 w-full rounded-full bg-gray-200">
              <div className="h-2 rounded-full bg-green-500 transition-all" style={{ width: `${progress.progress_percent}%` }} />
            </div>
            <div className="grid grid-cols-2 gap-3 text-sm sm:grid-cols-4">
              <div><span className="text-gray-500">Targets finished:</span> {progress.completed_targets}/{progress.total_targets}</div>
              <div><span className="text-gray-500">Jobs finished:</span> {progress.targets.reduce((sum, t) => sum + t.finished_jobs, 0)}/{progress.total_jobs}</div>
              <div><span className="text-gray-500">Running:</span> {progress.status_counts.running}</div>
              <div><span className="text-gray-500">Queued:</span> {progress.status_counts.queued}</div>
              <div><span className="text-gray-500">Completed:</span> {progress.status_counts.completed}</div>
              <div><span className="text-gray-500">Failed:</span> {progress.status_counts.failed}</div>
              <div><span className="text-gray-500">Cancelled:</span> {progress.status_counts.cancelled}</div>
            </div>
          </div>
        )}

        {/* --- Bulk target input (multiline, NAME:TARGET optional) --- */}
        <form onSubmit={addBulkTargets} className="rounded-lg border border-gray-200 bg-white p-4 space-y-3">
          <div>
            <span className="block text-sm font-medium text-gray-700">Add targets</span>
            <p className="mt-0.5 text-xs text-gray-500">
              One target per line as <code className="font-mono">&quot;NAME&quot;:&quot;TARGET&quot;</code>.
              Both values must be quoted. Blank lines are ignored.
            </p>
          </div>
          <BulkTargetInput
            text={bulkInput}
            setText={setBulkInput}
            validateFn={validateBulkInput}
            placeholder={BULK_PLACEHOLDER[campaign.assessment_type]}
          />
          <div className="flex items-center gap-2">
            <button
              type="submit"
              disabled={adding}
              className="rounded bg-gray-900 px-4 py-1.5 text-sm text-white disabled:opacity-50"
            >
              {adding ? "Adding…" : "Add targets"}
            </button>
            <span className="text-xs text-gray-500">
              Targets must be valid for a <strong>{campaign.assessment_type.replace("_", " ")}</strong> campaign.
            </span>
          </div>
        </form>

        {/* --- Target list: name and value shown separately --- */}
        <div className="rounded-lg border border-gray-200 bg-white">
          <div className="border-b border-gray-200 bg-gray-50 px-4 py-3 text-sm font-medium text-gray-700">
            Targets ({targets.length})
          </div>
          <table className="w-full text-left">
            <thead className="bg-gray-50">
              <tr>
                <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Name</th>
                <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Target</th>
                <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Status</th>
                <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Jobs</th>
                <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Progress</th>
                <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500 text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {targets.map((t) => {
                const detail = progress?.targets.find((x) => x.target_id === t.id)
                return (
                  <tr key={t.id} className="border-b border-gray-100 hover:bg-gray-50">
                    <td className="px-4 py-3 text-sm font-medium text-gray-900">{t.title}</td>
                    <td className="px-4 py-3 font-mono text-xs text-gray-600">
                      <span className="break-all">{t.target}</span>
                      {detail && <span className="mt-0.5 block text-[10px] uppercase text-gray-400">{detail.target_type.replace("_", " ")}</span>}
                    </td>
                    <td className="px-4 py-3 text-sm">
                      <span className={`rounded px-2 py-0.5 text-xs font-medium ${STATUS_COLORS[t.status] || "bg-gray-100 text-gray-700"}`}>
                        {t.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-xs text-gray-600">
                      {detail && detail.jobs.length > 0 ? (
                        <div className="space-y-0.5">
                          {detail.jobs.map((j) => (
                            <Link key={j.id} href={`/assessment/${j.id}`} className="block hover:underline">
                              <span className="font-medium">{j.scanner_label}</span> — {j.status}
                            </Link>
                          ))}
                        </div>
                      ) : (
                        <span className="text-gray-400">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-xs text-gray-600">
                      {detail && detail.total_jobs > 0 ? `${detail.progress_percent}%` : "—"}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="flex flex-wrap justify-end gap-1">
                        <Link
                          href={`/assessment/new?campaign=${campaign.id}&target=${t.id}`}
                          className="rounded px-2 py-1 text-xs text-green-700 hover:bg-green-50"
                        >
                          Assess
                        </Link>
                        <button
                          onClick={() => setConfirm({ kind: "remove-target", targetId: t.id, name: t.title })}
                          className="rounded px-2 py-1 text-xs text-red-600 hover:bg-red-50"
                        >
                          Remove
                        </button>
                      </div>
                    </td>
                  </tr>
                )
              })}
              {targets.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-sm text-gray-500">
                    No targets yet. Add targets above.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <Modal
        open={confirm !== null}
        title={confirm?.kind === "cancel-campaign" ? "Cancel this campaign?" : "Remove this target?"}
        description={
          confirm?.kind === "cancel-campaign"
            ? "All queued and running jobs in this campaign will be cancelled. Completed results are preserved. This cannot be undone."
            : `"${confirm && "name" in confirm ? confirm.name : ""}" will be removed from this campaign. This cannot be undone.`
        }
        confirmLabel={confirm?.kind === "cancel-campaign" ? "Cancel campaign" : "Remove target"}
        danger
        busy={confirmBusy}
        error={confirmError}
        onConfirm={handleConfirm}
        onClose={closeConfirm}
      />
    </DashboardShell>
  )
}
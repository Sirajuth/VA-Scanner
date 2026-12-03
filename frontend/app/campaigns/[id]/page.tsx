"use client"

import { useEffect, useState } from "react"
import { api } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"

type Campaign = {
  id: string
  name: string
  assessment_type: string
  status: string
  target_count: number
  created_at: string
  updated_at: string
  started_at?: string | null
  completed_at?: string | null
  cancelled_at?: string | null
  description?: string | null
}

type Target = {
  id: string
  campaign_id: string
  asset_id?: string | null
  asset_name?: string | null
  asset_identifier?: string | null
  title: string
  target: string
  status: string
  scanner_profiles?: string | null
  position: number
  created_at: string
  updated_at: string
}

type PageResult = {
  items: Target[]
  meta: { total: number; page: number; per_page: number; pages: number }
}

export default function CampaignDetailPage({
  params,
}: {
  params: { id: string }
}) {
  const [campaign, setCampaign] = useState<Campaign | null>(null)
  const [targets, setTargets] = useState<Target[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [newTarget, setNewTarget] = useState("")
  const [progress, setProgress] = useState<any>(null)
  const [starting, setStarting] = useState(false)

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const [c, t] = await Promise.all([
        api.campaigns.get(params.id),
        api.campaignTargets.list(params.id),
      ])
      setCampaign(c)
      setTargets((t as PageResult).items)
      // Load execution progress (Phase 3)
      try {
        const p = await api.scans.campaignProgress(params.id)
        setProgress(p)
      } catch {
        setProgress(null)
      }
    } catch (e: any) {
      setError(e.message || "Failed to load campaign")
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params.id])

  useEffect(() => {
    if (!campaign || !["running", "queued"].includes(campaign.status)) return
    const interval = setInterval(async () => {
      try {
        const [c, p] = await Promise.all([
          api.campaigns.get(params.id),
          api.scans.campaignProgress(params.id),
        ])
        setCampaign(c)
        setProgress(p)
        const t = await api.campaignTargets.list(params.id)
        setTargets((t as PageResult).items)
      } catch {
        /* ignore polling errors */
      }
    }, 5000)
    return () => clearInterval(interval)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [campaign?.status])

  const startScan = async () => {
    setStarting(true)
    setError(null)
    try {
      await api.scans.startCampaign(params.id, {
        scanner_type: "safe_test",
        profile: "quick",
        config: { duration_seconds: 3 },
      })
      await load()
    } catch (e: any) {
      setError(e.message || "Failed to start scan")
    } finally {
      setStarting(false)
    }
  }

  const cancelCampaign = async () => {
    if (!window.confirm("Cancel this campaign? All queued/running jobs will be cancelled.")) return
    try {
      await api.scans.cancelCampaign(params.id)
      await load()
    } catch (e: any) {
      setError(e.message || "Failed to cancel campaign")
    }
  }

  const statusColor = (s: string) => {
    switch (s) {
      case "completed": return "bg-green-100 text-green-700"
      case "running": return "bg-blue-100 text-blue-700"
      case "queued": return "bg-yellow-100 text-yellow-700"
      case "failed": return "bg-red-100 text-red-700"
      case "cancelled": return "bg-gray-100 text-gray-700"
      default: return "bg-gray-100 text-gray-700"
    }
  }

  const addTarget = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    try {
      await api.campaignTargets.add(params.id, {
        asset_ids: [newTarget],
      })
      setNewTarget("")
      await load()
    } catch (e: any) {
      setError(e.message || "Failed to add target")
    }
  }

  const removeTarget = async (targetId: string) => {
    if (!window.confirm("Remove this target?")) return
    try {
      await api.campaignTargets.remove(params.id, targetId)
      await load()
    } catch (e: any) {
      setError(e.message || "Failed to remove target")
    }
  }

  if (loading) {
    return (
      <DashboardShell title="Campaign" description="" />
    )
  }

  if (error || !campaign) {
    return (
      <DashboardShell title="Campaign" description="" />
    )
  }

  const canStart = ["draft", "cancelled"].includes(campaign.status)
  const canCancel = ["queued", "running"].includes(campaign.status)

  return (
    <DashboardShell title={campaign.name} description={campaign.description || "Campaign details"}>
      <div className="space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <p className="text-sm text-gray-600">{campaign.assessment_type.replace("_", " ")}</p>
            <div className="flex gap-2 text-sm">
              <span className={`px-2 py-0.5 rounded text-xs font-medium ${statusColor(campaign.status)}`}>
                {campaign.status}
              </span>
              <span className="text-gray-500">{campaign.target_count} target{campaign.target_count === 1 ? "" : "s"}</span>
            </div>
          </div>
          <div className="flex gap-2">
            {canStart && (
              <button
                onClick={startScan}
                disabled={starting}
                className="rounded bg-green-600 px-4 py-1.5 text-sm text-white hover:bg-green-700 disabled:opacity-50"
              >
                {starting ? "Starting…" : "Start Scan"}
              </button>
            )}
            {canCancel && (
              <button
                onClick={cancelCampaign}
                className="rounded bg-red-600 px-4 py-1.5 text-sm text-white hover:bg-red-700"
              >
                Cancel Campaign
              </button>
            )}
          </div>
        </div>

        {progress && progress.total_jobs > 0 && (
          <div className="rounded-lg border border-gray-200 bg-white p-4">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-sm font-medium text-gray-700">Execution Progress</span>
              <span className="text-sm text-gray-500">{progress.progress_percent}%</span>
            </div>
            <div className="mb-3 h-2 w-full rounded-full bg-gray-200">
              <div
                className="h-2 rounded-full bg-green-500 transition-all"
                style={{ width: `${progress.progress_percent}%` }}
              />
            </div>
            <div className="grid grid-cols-2 gap-3 text-sm sm:grid-cols-4">
              <div><span className="text-gray-500">Total Jobs:</span> {progress.total_jobs}</div>
              <div><span className="text-gray-500">Queued:</span> {progress.queued}</div>
              <div><span className="text-gray-500">Running:</span> {progress.running}</div>
              <div><span className="text-gray-500">Completed:</span> {progress.completed}</div>
              <div><span className="text-gray-500">Failed:</span> {progress.failed}</div>
              <div><span className="text-gray-500">Cancelled:</span> {progress.cancelled}</div>
              <div className="col-span-2">
                <span className="text-gray-500">Started:</span>{" "}
                {progress.started_at ? new Date(progress.started_at).toLocaleString() : "—"}
              </div>
            </div>
          </div>
        )}

        <div className="flex items-center justify-between rounded-lg border border-gray-200 bg-white p-4">
          <div className="flex-1 flex items-center gap-4">
            <label className="text-sm font-medium text-gray-700">Target</label>
            <input
              value={newTarget}
              onChange={(e) => setNewTarget(e.target.value)}
              className="border border-gray-300 rounded px-3 py-1 text-sm w-full max-w-xs"
              placeholder="Asset or target value"
            />
          </div>
          <button
            onClick={addTarget}
            disabled={!newTarget.trim()}
            className="px-4 py-1.5 bg-gray-900 text-white rounded text-sm disabled:opacity-50"
          >
            Add Target
          </button>
        </div>

        <div className="rounded-lg border border-gray-200 bg-white overflow-hidden">
          <div className="px-4 py-3 bg-gray-50 border-b border-gray-200">
            <span className="text-sm font-medium text-gray-700">Targets ({targets.length})</span>
          </div>
          <table className="w-full text-left">
            <thead className="bg-gray-50">
              <tr>
                <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Target</th>
                <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Title</th>
                <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Status</th>
                <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Position</th>
                <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Created</th>
                <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200 text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {targets.map((t) => (
                <tr key={t.id} className="border-b border-gray-100">
                  <td className="px-4 py-3 text-sm text-gray-600">{t.target}</td>
                  <td className="px-4 py-3 text-sm text-gray-900">{t.title}</td>
                  <td className="px-4 py-3 text-sm text-gray-600">
                    <span className={`px-2 py-0.5 rounded text-xs font-medium ${statusColor(t.status)}`}>
                      {t.status}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-sm text-gray-600">{t.position}</td>
                  <td className="px-4 py-3 text-sm text-gray-500">{new Date(t.created_at).toLocaleString()}</td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => removeTarget(t.id)}
                      className="text-xs text-red-600 hover:underline"
                    >
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
              {targets.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-4 text-center text-sm text-gray-500">
                    No targets yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </DashboardShell>
  )
}

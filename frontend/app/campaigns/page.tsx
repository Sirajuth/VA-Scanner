"use client"

import Link from "next/link"
import { useRouter } from "next/navigation"
import { useCallback, useEffect, useState } from "react"
import { api, getErrorMessage } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"
import BulkTargetInput, { type BulkResult } from "@/components/BulkTargetInput"
import Modal from "@/components/Modal"
import { useToast } from "@/components/Toast"

type AssessmentType = "host_network" | "web_application" | "combined"

type Campaign = {
  id: string
  name: string
  description: string | null
  assessment_type: AssessmentType
  status: string
  target_count: number
  created_at: string
}

type PageResult = { items: Campaign[]; meta: { total: number; pages: number; page: number } }

const TYPE_LABELS: Record<AssessmentType, string> = {
  host_network: "Host / Network",
  web_application: "Web Application",
  combined: "Combined",
}

const STATUS_STYLES: Record<string, string> = {
  draft: "bg-gray-100 text-gray-700",
  queued: "bg-blue-100 text-blue-700",
  running: "bg-yellow-100 text-yellow-700",
  completed: "bg-green-100 text-green-700",
  failed: "bg-red-100 text-red-700",
  cancelled: "bg-purple-100 text-purple-700",
}

const PLACEHOLDERS: Record<AssessmentType, string> = {
  combined: '"TESTDEV01":"10.2.1.15"\n"PROD-WEB01":"https://example.com"\n"API-PRODUCTION":"api.example.com"',
  host_network: '"TESTDEV01":"10.2.1.15"\n"MAIL-SERVER":"10.2.1.25"\n"OFFICE-NETWORK":"10.2.0.0/24"',
  web_application: '"PROD-WEB01":"https://example.com"\n"API-PRODUCTION":"api.example.com"\n"PUBLIC-WEBSITE":"https://company.co.id"',
}

export default function CampaignsPage() {
  const router = useRouter()
  const toast = useToast()
  const [campaigns, setCampaigns] = useState<Campaign[]>([])
  const [meta, setMeta] = useState<PageResult["meta"] | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [page, setPage] = useState(1)

  const [name, setName] = useState("")
  const [description, setDescription] = useState("")
  const [assessmentType, setAssessmentType] = useState<AssessmentType>("combined")
  const [targetText, setTargetText] = useState("")
  const [creating, setCreating] = useState(false)

  const [editing, setEditing] = useState<Campaign | null>(null)
  const [editName, setEditName] = useState("")
  const [editDescription, setEditDescription] = useState("")
  const [editType, setEditType] = useState<AssessmentType>("combined")
  const [savingEdit, setSavingEdit] = useState(false)

  const [deleting, setDeleting] = useState<Campaign | null>(null)
  const [deleteBusy, setDeleteBusy] = useState(false)
  const [deleteError, setDeleteError] = useState<string | null>(null)
  const [runningId, setRunningId] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const result = await api.campaigns.list({ page, per_page: 20 })
      setCampaigns(result.items)
      setMeta(result.meta)
    } catch (e) {
      setError(getErrorMessage(e, "Failed to load campaigns."))
    } finally {
      setLoading(false)
    }
  }, [page])

  useEffect(() => {
    load()
  }, [load])

  const validateTargets = useCallback(
    (input: string) => api.campaignTargets.validateByType(assessmentType, input),
    [assessmentType],
  )

  const createCampaign = async (e: React.FormEvent) => {
    e.preventDefault()
    setCreating(true)
    setError(null)
    try {
      const validation = await validateTargets(targetText)
      if (!validation.valid || validation.parsed.length === 0) {
        // BulkTargetInput already displays the line-specific errors.
        if (validation.parsed.length === 0 && validation.errors.length === 0) {
          toast.error("Enter at least one target.")
        }
        return
      }
      const campaign = await api.campaigns.create({
        name: name.trim(),
        description: description.trim() || null,
        assessment_type: assessmentType,
        targets: validation.parsed.map((target) => ({
          title: target.name,
          target: target.target,
        })),
      })
      toast.success("Campaign created.")
      setName("")
      setDescription("")
      setTargetText("")
      router.push(`/campaigns/${campaign.id}`)
    } catch (e) {
      toast.error(getErrorMessage(e, "Could not create the campaign."))
    } finally {
      setCreating(false)
    }
  }

  const openEdit = (campaign: Campaign) => {
    setEditing(campaign)
    setEditName(campaign.name)
    setEditDescription(campaign.description || "")
    setEditType(campaign.assessment_type)
  }

  const saveEdit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!editing) return
    setSavingEdit(true)
    try {
      await api.campaigns.update(editing.id, {
        name: editName.trim(),
        description: editDescription.trim() || null,
        assessment_type: editType,
      })
      toast.success("Campaign updated.")
      setEditing(null)
      await load()
    } catch (e) {
      toast.error(getErrorMessage(e, "Could not update the campaign."))
    } finally {
      setSavingEdit(false)
    }
  }

  const runCampaign = async (campaign: Campaign) => {
    setRunningId(campaign.id)
    try {
      await api.scans.startCampaign(campaign.id, {
        scanner_type: "combined",
        profile: "quick",
        authorization_acknowledged: true,
      })
      toast.success("Campaign scans queued.")
      router.push(`/campaigns/${campaign.id}`)
    } catch (e) {
      toast.error(getErrorMessage(e, "Could not start the campaign."))
    } finally {
      setRunningId(null)
    }
  }

  const confirmDelete = async () => {
    if (!deleting) return
    setDeleteBusy(true)
    setDeleteError(null)
    try {
      await api.campaigns.delete(deleting.id)
      toast.success("Campaign deleted.")
      setDeleting(null)
      await load()
    } catch (e) {
      setDeleteError(getErrorMessage(e, "Could not delete the campaign."))
    } finally {
      setDeleteBusy(false)
    }
  }

  return (
    <DashboardShell
      title="Assessment Campaigns"
      description="Create campaigns with multiple targets, then run every applicable scanner from one action."
    >
      <div className="space-y-6">
        {error && (
          <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">
            {error}
          </div>
        )}

        <form onSubmit={createCampaign} className="space-y-4 rounded-lg border border-gray-200 bg-white p-4 sm:p-5">
          <div>
            <h3 className="text-sm font-semibold text-gray-900">Create campaign</h3>
            <p className="mt-0.5 text-xs text-gray-500">
              Paste all targets below. Review the parsed list before creating the campaign.
            </p>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="flex flex-col gap-1 text-sm font-medium text-gray-700">
              Campaign name
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
                maxLength={255}
                className="rounded border border-gray-300 px-3 py-2 text-sm font-normal"
                placeholder="External Infrastructure Assessment"
              />
            </label>
            <label className="flex flex-col gap-1 text-sm font-medium text-gray-700">
              Assessment type
              <select
                value={assessmentType}
                onChange={(e) => setAssessmentType(e.target.value as AssessmentType)}
                className="rounded border border-gray-300 px-3 py-2 text-sm font-normal"
              >
                <option value="combined">Combined</option>
                <option value="host_network">Host / Network</option>
                <option value="web_application">Web Application</option>
              </select>
            </label>
          </div>
          <label className="block text-sm font-medium text-gray-700">
            Description
            <input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="mt-1 w-full rounded border border-gray-300 px-3 py-2 text-sm font-normal"
              placeholder="Optional"
            />
          </label>
          <BulkTargetInput
            text={targetText}
            setText={setTargetText}
            validateFn={validateTargets}
            placeholder={PLACEHOLDERS[assessmentType]}
          />
          <button
            type="submit"
            disabled={creating || !name.trim() || !targetText.trim()}
            className="rounded-md bg-green-600 px-4 py-2 text-sm font-medium text-white hover:bg-green-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {creating ? "Creating…" : "Create Campaign"}
          </button>
        </form>

        {editing && (
          <form onSubmit={saveEdit} className="space-y-3 rounded-lg border border-blue-200 bg-blue-50 p-4">
            <h3 className="text-sm font-semibold text-gray-900">Edit campaign</h3>
            <div className="grid gap-3 sm:grid-cols-2">
              <input
                value={editName}
                onChange={(e) => setEditName(e.target.value)}
                required
                className="rounded border border-gray-300 px-3 py-2 text-sm"
                aria-label="Campaign name"
              />
              <select
                value={editType}
                onChange={(e) => setEditType(e.target.value as AssessmentType)}
                className="rounded border border-gray-300 px-3 py-2 text-sm"
                aria-label="Assessment type"
              >
                <option value="combined">Combined</option>
                <option value="host_network">Host / Network</option>
                <option value="web_application">Web Application</option>
              </select>
            </div>
            <input
              value={editDescription}
              onChange={(e) => setEditDescription(e.target.value)}
              className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
              placeholder="Description"
              aria-label="Campaign description"
            />
            <div className="flex gap-2">
              <button
                type="submit"
                disabled={savingEdit}
                className="rounded bg-gray-900 px-3 py-1.5 text-sm text-white disabled:opacity-50"
              >
                {savingEdit ? "Saving…" : "Save changes"}
              </button>
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="rounded border border-gray-300 bg-white px-3 py-1.5 text-sm text-gray-700"
              >
                Cancel
              </button>
            </div>
          </form>
        )}

        <div className="overflow-hidden rounded-lg border border-gray-200 bg-white">
          <div className="border-b border-gray-200 bg-gray-50 px-4 py-3 text-sm font-medium text-gray-700">
            Campaigns {meta ? `(${meta.total})` : ""}
          </div>
          {loading ? (
            <div className="p-8 text-center text-sm text-gray-500">Loading campaigns…</div>
          ) : campaigns.length === 0 ? (
            <div className="p-8 text-center text-sm text-gray-500">No campaigns yet. Create one above.</div>
          ) : (
            <table className="w-full table-fixed text-left">
              <thead className="bg-gray-50">
                <tr>
                  <th className="w-[30%] px-3 py-3 text-xs font-medium uppercase text-gray-500">Campaign</th>
                  <th className="w-[17%] px-3 py-3 text-xs font-medium uppercase text-gray-500">Type</th>
                  <th className="w-[10%] px-3 py-3 text-xs font-medium uppercase text-gray-500">Targets</th>
                  <th className="w-[13%] px-3 py-3 text-xs font-medium uppercase text-gray-500">Status</th>
                  <th className="w-[30%] px-3 py-3 text-right text-xs font-medium uppercase text-gray-500">Actions</th>
                </tr>
              </thead>
              <tbody>
                {campaigns.map((campaign) => {
                  const canRun = ["draft", "cancelled"].includes(campaign.status)
                  const canDelete = ["draft", "failed", "cancelled"].includes(campaign.status)
                  return (
                    <tr key={campaign.id} className="border-t border-gray-100 align-top hover:bg-gray-50">
                      <td className="min-w-0 px-3 py-3">
                        <Link href={`/campaigns/${campaign.id}`} className="block truncate text-sm font-medium text-blue-600 hover:underline" title={campaign.name}>
                          {campaign.name}
                        </Link>
                        {campaign.description && <p className="mt-0.5 line-clamp-2 text-xs text-gray-500">{campaign.description}</p>}
                      </td>
                      <td className="px-3 py-3 text-xs text-gray-600">{TYPE_LABELS[campaign.assessment_type]}</td>
                      <td className="px-3 py-3 text-sm text-gray-700">{campaign.target_count}</td>
                      <td className="px-3 py-3">
                        <span className={`rounded px-2 py-0.5 text-xs font-medium ${STATUS_STYLES[campaign.status] || "bg-gray-100 text-gray-700"}`}>
                          {campaign.status}
                        </span>
                      </td>
                      <td className="px-3 py-3">
                        <div className="flex flex-wrap justify-end gap-1">
                          <Link href={`/campaigns/${campaign.id}`} className="rounded px-2 py-1 text-xs text-gray-700 hover:bg-gray-100">View</Link>
                          <button onClick={() => openEdit(campaign)} className="rounded px-2 py-1 text-xs text-blue-600 hover:bg-blue-50">Edit</button>
                          {canRun && (
                            <button
                              onClick={() => runCampaign(campaign)}
                              disabled={runningId === campaign.id || campaign.target_count === 0}
                              className="rounded px-2 py-1 text-xs text-green-700 hover:bg-green-50 disabled:opacity-50"
                            >
                              {runningId === campaign.id ? "Starting…" : "Run"}
                            </button>
                          )}
                          {canDelete && (
                            <button onClick={() => { setDeleting(campaign); setDeleteError(null) }} className="rounded px-2 py-1 text-xs text-red-600 hover:bg-red-50">Delete</button>
                          )}
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>

        {meta && meta.pages > 1 && (
          <div className="flex items-center gap-2 text-sm">
            <button disabled={page <= 1} onClick={() => setPage(page - 1)} className="rounded border border-gray-300 px-3 py-1 disabled:opacity-50">Previous</button>
            <span className="text-gray-600">Page {page} of {meta.pages}</span>
            <button disabled={page >= meta.pages} onClick={() => setPage(page + 1)} className="rounded border border-gray-300 px-3 py-1 disabled:opacity-50">Next</button>
          </div>
        )}
      </div>

      <Modal
        open={deleting !== null}
        title="Delete campaign?"
        description={
          deleting
            ? `"${deleting.name}" and its scan-job records will be removed. Persisted findings are preserved. This cannot be undone.`
            : ""
        }
        confirmLabel="Delete campaign"
        danger
        busy={deleteBusy}
        error={deleteError}
        onConfirm={confirmDelete}
        onClose={() => { if (!deleteBusy) setDeleting(null) }}
      />
    </DashboardShell>
  )
}
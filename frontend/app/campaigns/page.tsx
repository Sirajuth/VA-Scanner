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
}

type PageResult = {
  items: Campaign[]
  meta: { total: number; page: number; per_page: number; pages: number }
}

export default function CampaignsPage() {
  const [campaigns, setCampaigns] = useState<Campaign[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [name, setName] = useState("")
  const [assessmentType, setAssessmentType] = useState("combined")

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await api.campaigns.list()
      setCampaigns(data.items)
    } catch (e: any) {
      setError(e.message || "Failed to load campaigns")
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const create = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    try {
      await api.campaigns.create({
        name,
        assessment_type: assessmentType,
      })
      setName("")
      await load()
    } catch (e: any) {
      setError(e.message || "Failed to create campaign")
    }
  }

  const remove = async (id: string) => {
    if (!window.confirm("Delete this campaign?")) return
    try {
      await api.campaigns.delete(id)
      await load()
    } catch (e: any) {
      setError(e.message || "Failed to delete campaign")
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

  return (
    <DashboardShell
      title="Assessment Campaigns"
      description="Create, inspect, cancel, and delete assessment campaigns."
    >
      <div className="space-y-4">
        {loading ? (
          <div className="py-8 text-center text-gray-500">Loading campaigns…</div>
        ) : error ? (
          <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-red-700">
            {error}
          </div>
        ) : (
          <>
            <div className="flex items-center justify-between">
              <div className="flex-1">
                <p className="text-sm text-gray-600">
                  {campaigns.length} campaign{campaigns.length === 1 ? "" : "s"}
                </p>
              </div>
              <button
                onClick={() => setError(null)}
                className="hidden sm:block px-3 py-1.5 border border-gray-300 rounded text-sm hover:bg-gray-50"
              >
                New Campaign
              </button>
            </div>

            <form
              onSubmit={create}
              className="rounded-lg border border-gray-200 bg-white p-4 space-y-3"
            >
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
                <label className="flex flex-col gap-1 text-sm font-medium text-gray-700">
                  Name
                  <input
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    className="border border-gray-300 rounded px-3 py-1 text-sm"
                    placeholder="Campaign name"
                  />
                </label>
                <label className="flex flex-col gap-1 text-sm font-medium text-gray-700">
                  Type
                  <select
                    value={assessmentType}
                    onChange={(e) => setAssessmentType(e.target.value)}
                    className="border border-gray-300 rounded px-3 py-1 text-sm"
                  >
                    <option value="combined">Combined</option>
                    <option value="host_network">Host/Network</option>
                    <option value="web_application">Web Application</option>
                  </select>
                </label>
                <div className="col-span-3 sm:col-span-1 flex items-end">
                  <button
                    type="submit"
                    disabled={!name.trim()}
                    className="px-4 py-1.5 bg-gray-900 text-white rounded text-sm disabled:opacity-50"
                  >
                    Create
                  </button>
                </div>
              </div>
            </form>

            <div className="rounded-lg border border-gray-200 bg-white overflow-hidden">
              <table className="w-full text-left">
                <thead className="bg-gray-50">
                  <tr>
                    <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Name</th>
                    <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Type</th>
                    <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Status</th>
                    <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Targets</th>
                    <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Created</th>
                  </tr>
                </thead>
                <tbody>
                  {campaigns.map((c) => (
                    <tr key={c.id} className="border-b border-gray-100 group hover:bg-gray-50">
                      <td className="px-4 py-3 text-sm font-medium text-gray-900">{c.name}</td>
                      <td className="px-4 py-3 text-sm text-gray-600">{c.assessment_type.replace("_", " ")}</td>
                      <td className="px-4 py-3 text-sm text-gray-600">
                        <span className={`px-2 py-0.5 rounded text-xs font-medium ${statusColor(c.status)}`}>
                          {c.status}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-sm text-gray-600">{c.target_count}</td>
                      <td className="px-4 py-3 text-sm text-gray-500">{new Date(c.created_at).toLocaleString()}</td>
                    </tr>
                  ))}
                  {campaigns.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-4 py-4 text-center text-sm text-gray-500">
                        No campaigns yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {campaigns.length > 0 && (
              <div className="space-y-2">
                <h3 className="text-sm font-semibold text-gray-700">Delete campaigns</h3>
                <div className="space-y-1">
                  {campaigns.map((c) => (
                    <div key={c.id} className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        id={`del-${c.id}`}
                        className="rounded text-gray-600"
                      />
                      <label htmlFor={`del-${c.id}`} className="text-sm text-gray-700">
                        {c.name} ({c.status})
                      </label>
                      <button
                        type="button"
                        onClick={() => remove(c.id)}
                        className="text-xs text-red-600 hover:underline ml-auto"
                      >
                        Delete
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </DashboardShell>
  )
}

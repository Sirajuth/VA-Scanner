"use client"

import { useEffect, useState } from "react"
import { api } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"

type Asset = {
  id: string
  name: string
  asset_type: string
  identifier: string
  description?: string | null
  tags?: string | null
  created_at: string
  updated_at: string
}

type PageResult = {
  items: Asset[]
  meta: { total: number; page: number; per_page: number; pages: number }
}

export default function AssetsPage() {
  const [assets, setAssets] = useState<Asset[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [meta, setMeta] = useState<PageResult["meta"] | null>(null)

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await api.assets.list()
      setAssets(data.items)
      setMeta(data.meta)
    } catch (e: any) {
      setError(e.message || "Failed to load assets")
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  return (
    <DashboardShell
      title="Assets"
      description="Manage hosts, networks, web applications, domains, and IP ranges."
    >
      <div className="space-y-4">
        {loading ? (
          <div className="py-8 text-center text-gray-500">Loading assets…</div>
        ) : error ? (
          <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-red-700">
            {error}
          </div>
        ) : (
          <>
            <div className="flex items-center justify-between">
              <div className="flex-1">
                <p className="text-sm text-gray-600">
                  {meta ? `Showing ${assets.length} of ${meta.total} assets` : ""}
                </p>
              </div>
            </div>

            <div className="rounded-lg border border-gray-200 bg-white overflow-hidden">
              <table className="w-full text-left">
                <thead className="bg-gray-50">
                  <tr>
                    <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Name</th>
                    <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Type</th>
                    <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Identifier</th>
                    <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Description</th>
                    <th className="px-4 py-3 text-sm font-medium text-gray-600 border-b border-gray-200">Created</th>
                  </tr>
                </thead>
                <tbody>
                  {assets.map((a) => (
                    <tr key={a.id} className="border-b border-gray-100">
                      <td className="px-4 py-3 text-sm font-medium text-gray-900">{a.name}</td>
                      <td className="px-4 py-3 text-sm text-gray-600">{a.asset_type}</td>
                      <td className="px-4 py-3 text-sm text-gray-600">{a.identifier}</td>
                      <td className="px-4 py-3 text-sm text-gray-600">{a.description || "—"}</td>
                      <td className="px-4 py-3 text-sm text-gray-500">{new Date(a.created_at).toLocaleString()}</td>
                    </tr>
                  ))}
                  {assets.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-4 py-4 text-center text-sm text-gray-500">
                        No assets yet. Create one to get started.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {meta && meta.pages > 1 && (
              <div className="flex gap-2">
                {[...Array(meta.pages)].map((_, i) => (
                  <button
                    key={i}
                    disabled={meta.page === i + 1}
                    onClick={() => api.assets.list({ page: i + 1 }).then(load)}
                    className="px-3 py-1 border border-gray-300 rounded text-sm disabled:opacity-50"
                  >
                    {i + 1}
                  </button>
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </DashboardShell>
  )
}

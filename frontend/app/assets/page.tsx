"use client"

import Link from "next/link"
import { useCallback, useEffect, useState } from "react"
import { api, getErrorMessage } from "@/app/api"
import DashboardShell from "@/components/DashboardShell"
import Modal from "@/components/Modal"
import { useToast } from "@/components/Toast"

type AssetType = "host" | "network" | "web_application" | "domain" | "ip_range"

type Asset = {
  id: string
  name: string
  asset_type: AssetType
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

const ASSET_TYPES: Array<{ value: AssetType; label: string }> = [
  { value: "host", label: "Host" },
  { value: "network", label: "Network" },
  { value: "web_application", label: "Web Application" },
  { value: "domain", label: "Domain" },
  { value: "ip_range", label: "IP Range" },
]

const IDENTIFIER_PLACEHOLDER: Record<AssetType, string> = {
  host: "192.0.2.10 or app.example.test",
  network: "10.0.0.0/24",
  web_application: "https://app.example.test",
  domain: "example.test",
  ip_range: "10.0.0.0/24",
}

export default function AssetsPage() {
  const toast = useToast()
  const [assets, setAssets] = useState<Asset[]>([])
  const [meta, setMeta] = useState<PageResult["meta"] | null>(null)
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState("")
  const [assetTypeFilter, setAssetTypeFilter] = useState("")
  const [page, setPage] = useState(1)

  const [showForm, setShowForm] = useState(false)
  const [editing, setEditing] = useState<Asset | null>(null)
  const [form, setForm] = useState({
    name: "",
    asset_type: "host" as AssetType,
    identifier: "",
    description: "",
    tags: "",
  })
  const [saving, setSaving] = useState(false)

  const [viewing, setViewing] = useState<Asset | null>(null)
  const [deleting, setDeleting] = useState<Asset | null>(null)
  const [deleteError, setDeleteError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const params: Record<string, any> = { page, per_page: 20 }
      if (search.trim()) params.search = search.trim()
      if (assetTypeFilter) params.asset_type = assetTypeFilter
      const data = await api.assets.list(params)
      setAssets(data.items)
      setMeta(data.meta)
    } catch (e) {
      toast.error(getErrorMessage(e, "Failed to load assets."))
    } finally {
      setLoading(false)
    }
  }, [page, search, assetTypeFilter])

  useEffect(() => {
    load()
  }, [load])

  const openCreate = () => {
    setEditing(null)
    setForm({ name: "", asset_type: "host", identifier: "", description: "", tags: "" })
    setShowForm(true)
  }

  const openEdit = (asset: Asset) => {
    setEditing(asset)
    setForm({
      name: asset.name,
      asset_type: asset.asset_type,
      identifier: asset.identifier,
      description: asset.description || "",
      tags: asset.tags || "",
    })
    setShowForm(true)
  }

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!form.name.trim() || !form.identifier.trim()) {
      toast.error("Name and identifier are required.")
      return
    }
    setSaving(true)
    try {
      const body = {
        name: form.name.trim(),
        asset_type: form.asset_type,
        identifier: form.identifier.trim(),
        description: form.description.trim() || null,
        tags: form.tags.trim() || null,
      }
      if (editing) {
        await api.assets.update(editing.id, body)
        toast.success("Asset updated.")
      } else {
        await api.assets.create(body)
        toast.success("Asset created.")
      }
      setShowForm(false)
      setEditing(null)
      await load()
    } catch (e) {
      toast.error(getErrorMessage(e, "Could not save the asset."))
    } finally {
      setSaving(false)
    }
  }

  const confirmDelete = async () => {
    if (!deleting) return
    setDeleteError(null)
    try {
      await api.assets.delete(deleting.id)
      toast.success("Asset deleted.")
      setDeleting(null)
      setDeleteError(null)
      await load()
    } catch (e) {
      setDeleteError(getErrorMessage(e, "Could not delete the asset."))
    }
  }

  const resetFilters = () => {
    setSearch("")
    setAssetTypeFilter("")
    setPage(1)
  }

  return (
    <DashboardShell
      title="Assets"
      description="Manage hosts, networks, web applications, domains, and IP ranges. Assets can be attached to campaigns and scanned individually."
    >
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <input
            value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(1) }}
            className="rounded border border-gray-300 px-3 py-1.5 text-sm"
            placeholder="Search name or identifier…"
          />
          <select
            value={assetTypeFilter}
            onChange={(e) => { setAssetTypeFilter(e.target.value); setPage(1) }}
            className="rounded border border-gray-300 px-3 py-1.5 text-sm"
          >
            <option value="">All types</option>
            {ASSET_TYPES.map((t) => (
              <option key={t.value} value={t.value}>{t.label}</option>
            ))}
          </select>
          {(search || assetTypeFilter) && (
            <button onClick={resetFilters} className="rounded border border-gray-300 px-3 py-1.5 text-sm text-gray-600 hover:bg-gray-50">
              Clear
            </button>
          )}
          <button
            onClick={openCreate}
            className="ml-auto rounded-md bg-gray-900 px-4 py-2 text-sm font-medium text-white hover:bg-gray-800"
          >
            New Asset
          </button>
        </div>

        {showForm && (
          <form onSubmit={save} className="rounded-lg border border-gray-200 bg-white p-4 space-y-3">
            <h3 className="text-sm font-semibold text-gray-900">
              {editing ? "Edit asset" : "New asset"}
            </h3>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="flex flex-col gap-1 text-sm font-medium text-gray-700">
                Name
                <input
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  className="rounded border border-gray-300 px-3 py-1 text-sm"
                  placeholder="Web app 1"
                />
              </label>
              <label className="flex flex-col gap-1 text-sm font-medium text-gray-700">
                Type
                <select
                  value={form.asset_type}
                  onChange={(e) => setForm({ ...form, asset_type: e.target.value as AssetType })}
                  className="rounded border border-gray-300 px-3 py-1 text-sm"
                >
                  {ASSET_TYPES.map((t) => (
                    <option key={t.value} value={t.value}>{t.label}</option>
                  ))}
                </select>
              </label>
              <label className="flex flex-col gap-1 text-sm font-medium text-gray-700 sm:col-span-2">
                Identifier
                <input
                  value={form.identifier}
                  onChange={(e) => setForm({ ...form, identifier: e.target.value })}
                  className="rounded border border-gray-300 px-3 py-1 font-mono text-sm"
                  placeholder={IDENTIFIER_PLACEHOLDER[form.asset_type]}
                />
                <span className="text-xs font-normal text-gray-500">
                  Must be a valid value for the selected type (IP / hostname / CIDR / web URL).
                </span>
              </label>
              <label className="flex flex-col gap-1 text-sm font-medium text-gray-700">
                Description
                <input
                  value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })}
                  className="rounded border border-gray-300 px-3 py-1 text-sm"
                  placeholder="Optional"
                />
              </label>
              <label className="flex flex-col gap-1 text-sm font-medium text-gray-700">
                Tags
                <input
                  value={form.tags}
                  onChange={(e) => setForm({ ...form, tags: e.target.value })}
                  className="rounded border border-gray-300 px-3 py-1 text-sm"
                  placeholder="Optional, comma separated"
                />
              </label>
            </div>
            <div className="flex items-center gap-3">
              <button
                type="submit"
                disabled={saving}
                className="rounded bg-gray-900 px-4 py-1.5 text-sm text-white disabled:opacity-50"
              >
                {saving ? "Saving…" : editing ? "Save changes" : "Create asset"}
              </button>
              <button
                type="button"
                onClick={() => { setShowForm(false); setEditing(null) }}
                className="rounded border border-gray-300 px-4 py-1.5 text-sm text-gray-600 hover:bg-gray-50"
              >
                Cancel
              </button>
            </div>
          </form>
        )}

        <div className="overflow-x-auto rounded-lg border border-gray-200 bg-white">
          <table className="w-full text-left">
            <thead className="bg-gray-50">
              <tr>
                <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Name</th>
                <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Type</th>
                <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Identifier</th>
                <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500">Created</th>
                <th className="px-4 py-3 text-xs font-medium uppercase tracking-wide text-gray-500 text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {assets.map((a) => (
                <tr key={a.id} className="border-b border-gray-100 hover:bg-gray-50">
                  <td className="px-4 py-3 text-sm font-medium text-gray-900">{a.name}</td>
                  <td className="px-4 py-3 text-sm text-gray-600">{a.asset_type.replace("_", " ")}</td>
                  <td className="px-4 py-3 text-sm font-mono text-gray-700">{a.identifier}</td>
                  <td className="px-4 py-3 text-sm text-gray-500">{new Date(a.created_at).toLocaleString()}</td>
                  <td className="px-4 py-3 text-right">
                    <div className="flex justify-end gap-1">
                      <button
                        onClick={() => setViewing(a)}
                        className="rounded px-2 py-1 text-xs text-gray-600 hover:bg-gray-100"
                      >
                        View
                      </button>
                      <Link
                        href={`/assessment/new?asset=${a.id}`}
                        className="rounded px-2 py-1 text-xs text-green-700 hover:bg-green-50"
                      >
                        Assess
                      </Link>
                      <button
                        onClick={() => openEdit(a)}
                        className="rounded px-2 py-1 text-xs text-blue-600 hover:bg-blue-50"
                      >
                        Edit
                      </button>
                      <button
                        onClick={() => setDeleting(a)}
                        className="rounded px-2 py-1 text-xs text-red-600 hover:bg-red-50"
                      >
                        Delete
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {!loading && assets.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-sm text-gray-500">
                    No assets found. Create one to get started.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {meta && meta.pages > 1 && (
          <div className="flex items-center gap-2">
            <button
              disabled={meta.page <= 1}
              onClick={() => setPage(meta.page - 1)}
              className="rounded border border-gray-300 px-3 py-1 text-sm disabled:opacity-50"
            >
              Previous
            </button>
            <span className="text-sm text-gray-600">Page {meta.page} of {meta.pages}</span>
            <button
              disabled={meta.page >= meta.pages}
              onClick={() => setPage(meta.page + 1)}
              className="rounded border border-gray-300 px-3 py-1 text-sm disabled:opacity-50"
            >
              Next
            </button>
          </div>
        )}
      </div>

      {viewing && <AssetDetailModal asset={viewing} onClose={() => setViewing(null)} />}

      <Modal
        open={deleting !== null}
        title="Delete asset?"
        description={
          deleting
            ? `Are you sure you want to delete ${deleting.name} (${deleting.identifier})? This cannot be undone. Campaign target history is preserved.`
            : ""
        }
        confirmLabel="Delete asset"
        danger
        busy={false}
        error={deleteError}
        onConfirm={confirmDelete}
        onClose={() => { setDeleting(null); setDeleteError(null) }}
      />
    </DashboardShell>
  )
}

function AssetDetailModal({ asset, onClose }: { asset: Asset; onClose: () => void }) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4">
      <div className="w-full max-w-lg rounded-lg bg-white p-5 shadow-xl">
        <div className="flex items-start justify-between">
          <h3 className="text-base font-semibold text-gray-900">{asset.name}</h3>
          <button onClick={onClose} className="text-gray-400 hover:text-gray-600">✕</button>
        </div>
        <dl className="mt-4 space-y-2 text-sm">
          <div><dt className="inline font-medium text-gray-700">Type: </dt><dd className="inline text-gray-600">{asset.asset_type.replace("_", " ")}</dd></div>
          <div><dt className="inline font-medium text-gray-700">Identifier: </dt><dd className="inline font-mono text-gray-600">{asset.identifier}</dd></div>
          {asset.description && (
            <div><dt className="inline font-medium text-gray-700">Description: </dt><dd className="inline text-gray-600">{asset.description}</dd></div>
          )}
          {asset.tags && (
            <div><dt className="inline font-medium text-gray-700">Tags: </dt><dd className="inline text-gray-600">{asset.tags}</dd></div>
          )}
          <div><dt className="inline font-medium text-gray-700">Created: </dt><dd className="inline text-gray-600">{new Date(asset.created_at).toLocaleString()}</dd></div>
          <div><dt className="inline font-medium text-gray-700">Updated: </dt><dd className="inline text-gray-600">{new Date(asset.updated_at).toLocaleString()}</dd></div>
        </dl>
        <div className="mt-4 flex justify-end gap-2">
          <Link
            href={`/assessment/new?asset=${asset.id}`}
            className="rounded bg-green-600 px-4 py-1.5 text-sm text-white hover:bg-green-700"
          >
            Assess this asset
          </Link>
          <button onClick={onClose} className="rounded border border-gray-300 px-4 py-1.5 text-sm text-gray-600 hover:bg-gray-50">
            Close
          </button>
        </div>
      </div>
    </div>
  )
}

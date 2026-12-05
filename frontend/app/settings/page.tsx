"use client"

import { useEffect, useState } from "react"
import DashboardShell from "@/components/DashboardShell"
import { api } from "@/app/api"

type AIConfig = {
  mode: "disabled" | "local" | "cloud"
  disabled: boolean
  local: {
    provider: string
    base_url: string | null
    model: string | null
    inference_type: "same_machine" | "remote_private"
    verify_tls: boolean
    api_key_configured: boolean
    api_key_last4: string | null
  }
  cloud: {
    provider: string
    base_url: string | null
    model: string | null
    api_key_configured: boolean
    api_key_last4: string | null
    enabled: boolean
    approved: boolean
    approved_at: string | null
    allowed_categories: string[]
  }
  policy: { redaction_policy: string; blocked_by_default: string[] }
  limits: {
    max_context_tokens: number
    max_output_tokens: number
    timeout_seconds: number
    max_active_jobs: number
  }
  mcp_enabled: boolean
  last_test: { status: string | null; message: string | null; at: string | null }
}

const DATA_CATEGORIES = [
  "public_cve", "public_cwe", "public_cvss", "public_epss", "public_kev",
  "public_vendor_advisory", "public_references", "public_product_version",
  "internal_ip", "internal_hostname", "internal_domain_url",
  "asset_identifier", "org_identifier", "network_topology", "scan_metadata",
]

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="rounded-lg border border-gray-200 bg-white p-5">
      <h3 className="mb-4 text-sm font-semibold uppercase tracking-wide text-gray-500">
        {title}
      </h3>
      {children}
    </div>
  )
}

function Badge({ tone, children }: { tone: "green" | "red" | "amber" | "gray"; children: React.ReactNode }) {
  const tones = {
    green: "bg-green-100 text-green-800",
    red: "bg-red-100 text-red-800",
    amber: "bg-amber-100 text-amber-800",
    gray: "bg-gray-100 text-gray-800",
  }
  return (
    <span className={`rounded px-2 py-0.5 text-xs font-medium ${tones[tone]}`}>{children}</span>
  )
}

export default function SettingsPage() {
  const [config, setConfig] = useState<AIConfig | null>(null)
  const [adminToken, setAdminToken] = useState("")
  const [message, setMessage] = useState<{ tone: "green" | "red"; text: string } | null>(null)
  const [cloudConfirm, setCloudConfirm] = useState("")
  const [allowed, setAllowed] = useState<string[]>([])
  const [busy, setBusy] = useState(false)

  const load = async () => {
    try {
      setConfig(await api.ai.config())
    } catch (e) {
      setMessage({ tone: "red", text: `Failed to load AI config: ${(e as Error).message}` })
    }
  }

  useEffect(() => {
    load()
  }, [])

  const mutate = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true)
    setMessage(null)
    try {
      await fn()
      setMessage({ tone: "green", text: ok })
      await load()
    } catch (e) {
      setMessage({ tone: "red", text: (e as Error).message })
    } finally {
      setBusy(false)
    }
  }

  const headers = { "X-AI-Admin-Token": adminToken }

  return (
    <DashboardShell
      title="Settings"
      description="Platform configuration including optional AI integration and MCP."
    >
      <div className="space-y-6">
        {message && (
          <div className={`rounded p-3 text-sm ${message.tone === "green" ? "bg-green-50 text-green-800" : "bg-red-50 text-red-800"}`}>
            {message.text}
          </div>
        )}

        {config && (
          <>
            <Section title="AI Mode">
              <div className="mb-4 flex items-center gap-3">
                <span className="text-sm text-gray-600">Current mode:</span>
                <Badge tone={config.mode === "disabled" ? "gray" : config.mode === "local" ? "green" : "amber"}>
                  {config.mode.toUpperCase()}
                </Badge>
                <span className="text-xs text-gray-500">
                  Provider: {config.mode === "cloud" ? config.cloud.provider : config.local.provider}
                  {config.mode !== "disabled" && (
                    <> · Model: {config.mode === "cloud" ? (config.cloud.model ?? "—") : (config.local.model ?? "—")}</>
                  )}
                </span>
              </div>
              <div className="mb-3 flex gap-2">
                {(["disabled", "local", "cloud"] as const).map((m) => (
                  <button
                    key={m}
                    disabled={busy || !adminToken || (m === "cloud" && !(config.cloud.enabled && config.cloud.approved))}
                    onClick={() => mutate(() => api.ai.setMode(m, adminToken), `AI mode set to ${m}`)}
                    className="rounded border border-gray-300 px-3 py-1.5 text-sm font-medium text-gray-700 hover:bg-gray-100 disabled:opacity-50"
                  >
                    {m}
                  </button>
                ))}
              </div>
              <input
                type="password"
                placeholder="Admin token (X-AI-Admin-Token)"
                value={adminToken}
                onChange={(e) => setAdminToken(e.target.value)}
                className="w-full max-w-md rounded border border-gray-300 p-2 text-sm"
              />
              <p className="mt-2 text-xs text-gray-500">
                Mutations require an administrator token. Without it, changes fail closed.
              </p>
            </Section>

            <Section title="Local / Private Inference">
              <div className="grid gap-2 text-sm text-gray-700 sm:grid-cols-2">
                <div>Inference type: <Badge tone="gray">{config.local.inference_type}</Badge></div>
                <div>TLS verification: {config.local.verify_tls ? "enabled" : "disabled"}</div>
                <div>Endpoint: {config.local.base_url ?? "—"}</div>
                <div>
                  Credential:{" "}
                  {config.local.api_key_configured
                    ? `configured (••••${config.local.api_key_last4})`
                    : "none"}
                </div>
              </div>
              <p className="mt-3 text-xs text-gray-500">
                Local mode never falls back to a cloud provider. Configure via the API:
                PUT /api/v1/ai/config/local.
              </p>
            </Section>

            <Section title="Cloud Processing & Data Privacy">
              <div className="grid gap-2 text-sm text-gray-700 sm:grid-cols-2">
                <div>
                  Enablement:{" "}
                  <Badge tone={config.cloud.enabled ? "green" : "red"}>
                    {config.cloud.enabled ? "enabled" : "disabled"}
                  </Badge>
                </div>
                <div>
                  Approval:{" "}
                  <Badge tone={config.cloud.approved ? "green" : "red"}>
                    {config.cloud.approved ? "approved" : "not approved"}
                  </Badge>
                </div>
                <div>Allowed categories: {config.cloud.allowed_categories.length || "none"}</div>
                <div>Redaction policy: {config.policy.redaction_policy}</div>
              </div>
              <p className="mt-3 text-xs text-gray-700">
                Always blocked (even if allowed): {config.policy.blocked_by_default.join(", ")}
              </p>

              <div className="mt-4 space-y-2">
                <label className="block text-xs font-medium text-gray-600">
                  Allowed restricted categories
                </label>
                <div className="flex flex-wrap gap-2">
                  {DATA_CATEGORIES.map((c) => (
                    <label key={c} className="flex items-center gap-1 text-xs text-gray-700">
                      <input
                        type="checkbox"
                        checked={allowed.includes(c)}
                        onChange={(e) =>
                          setAllowed((prev) =>
                            e.target.checked ? [...prev, c] : prev.filter((x) => x !== c)
                          )
                        }
                      />
                      {c}
                    </label>
                  ))}
                </div>
                <input
                  type="text"
                  placeholder='Type CONFIRM to authorize cloud processing'
                  value={cloudConfirm}
                  onChange={(e) => setCloudConfirm(e.target.value)}
                  className="w-full max-w-md rounded border border-gray-300 p-2 text-sm"
                />
                <button
                  disabled={busy || !adminToken || cloudConfirm !== "CONFIRM"}
                  onClick={() =>
                    mutate(
                      () =>
                        api.ai.setCloudApproval(
                          { enabled: true, approved: true, confirmation: cloudConfirm, allowed_categories: allowed },
                          adminToken
                        ),
                      "Cloud processing approved"
                    )
                  }
                  className="rounded bg-red-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-red-700 disabled:opacity-50"
                >
                  Enable & Approve Cloud
                </button>
                <p className="text-xs text-gray-500">
                  Requiring explicit confirmation prevents accidental cloud enablement.
                  Configuring an API key is not approval.
                </p>
              </div>
            </Section>

            <Section title="Connection Test & Task Limits">
              <div className="mb-3 flex flex-wrap items-center gap-3 text-sm text-gray-700">
                <span>
                  Last test:{" "}
                  {config.last_test.status
                    ? `${config.last_test.status} — ${config.last_test.message ?? ""}`
                    : "never"}
                </span>
                <button
                  disabled={busy || !adminToken || config.mode === "disabled"}
                  onClick={() =>
                    mutate(
                      () => api.ai.testConnection(config.mode === "cloud" ? "cloud" : "local", adminToken),
                      "Connection test complete"
                    )
                  }
                  className="rounded border border-gray-300 px-3 py-1.5 text-sm font-medium text-gray-700 hover:bg-gray-100 disabled:opacity-50"
                >
                  Test connection
                </button>
              </div>
              <div className="grid gap-2 text-sm text-gray-700 sm:grid-cols-2">
                <div>Max context tokens: {config.limits.max_context_tokens}</div>
                <div>Max output tokens: {config.limits.max_output_tokens}</div>
                <div>Timeout: {config.limits.timeout_seconds}s</div>
                <div>Max concurrent AI jobs: {config.limits.max_active_jobs}</div>
              </div>
            </Section>

            <Section title="MCP (Model Context Protocol)">
              <div className="flex items-center gap-3 text-sm text-gray-700">
                <Badge tone={config.mcp_enabled ? "green" : "gray"}>
                  {config.mcp_enabled ? "enabled" : "disabled"}
                </Badge>
                <span>Read-only tools; independently enabled.</span>
                <button
                  disabled={busy || !adminToken}
                  onClick={() =>
                    mutate(
                      () => api.ai.setMcp(!config.mcp_enabled, adminToken),
                      `MCP ${config.mcp_enabled ? "disabled" : "enabled"}`
                    )
                  }
                  className="rounded border border-gray-300 px-3 py-1.5 text-sm font-medium text-gray-700 hover:bg-gray-100 disabled:opacity-50"
                >
                  {config.mcp_enabled ? "Disable" : "Enable"}
                </button>
              </div>
            </Section>
          </>
        )}
      </div>
    </DashboardShell>
  )
}
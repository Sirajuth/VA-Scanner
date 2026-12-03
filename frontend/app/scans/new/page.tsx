"use client"

import Link from "next/link"
import { useRouter } from "next/navigation"
import { useCallback, useEffect, useMemo, useState } from "react"
import DashboardShell from "@/components/DashboardShell"
import { api } from "@/app/api"

type Campaign = { id: string; name: string; target_count: number }
type Target = { id: string; campaign_id: string; title: string; target: string }
type Asset = { id: string; name: string; identifier: string; asset_type: string }
type ProfileInfo = {
  name: string
  label: string
  description: string
  min_timeout_seconds: number
  max_timeout_seconds: number
  defaults: Record<string, any>
}
type NseProfileInfo = { name: string; label: string; description: string; scripts: string[] }
type NseScriptInfo = {
  script_id: string
  summary: string
  category: string
  installed: boolean | null
}

type Form = {
  ports: string
  portList: string
  serviceDetection: boolean
  versionIntensity: number
  osDetection: boolean
  timing: number
  scanType: string
  nseProfile: string
  extraScripts: string[]
  timeoutSeconds: number
  maxRetries: number
  hostDiscovery: boolean
  dnsResolution: boolean
}

const DEFAULT_FORM: Form = {
  ports: "top100",
  portList: "",
  serviceDetection: true,
  versionIntensity: 5,
  osDetection: false,
  timing: 4,
  scanType: "connect",
  nseProfile: "",
  extraScripts: [],
  timeoutSeconds: 300,
  maxRetries: 2,
  hostDiscovery: false,
  dnsResolution: true,
}

export default function NewNmapScanPage() {
  const router = useRouter()
  const [mode, setMode] = useState<"campaign" | "asset">("campaign")
  const [campaigns, setCampaigns] = useState<Campaign[]>([])
  const [assets, setAssets] = useState<Asset[]>([])
  const [targets, setTargets] = useState<Target[]>([])
  const [campaignId, setCampaignId] = useState("")
  const [targetId, setTargetId] = useState("")
  const [assetId, setAssetId] = useState("")
  const [profiles, setProfiles] = useState<ProfileInfo[]>([])
  const [nseProfiles, setNseProfiles] = useState<NseProfileInfo[]>([])
  const [nseScripts, setNseScripts] = useState<NseScriptInfo[]>([])
  const [profile, setProfile] = useState("quick")
  const [form, setForm] = useState<Form>(DEFAULT_FORM)
  const [acknowledged, setAcknowledged] = useState(false)
  const [validation, setValidation] = useState<any>(null)
  const [submitting, setSubmitting] = useState(false)
  const [validating, setValidating] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const load = async () => {
      try {
        const [p, catalog, c, a] = await Promise.all([
          api.nmap.profiles(),
          api.nmap.nseCatalog(),
          api.campaigns.list({ per_page: 100 }),
          api.assets.list({ per_page: 200 }),
        ])
        setProfiles(p.profiles)
        setNseProfiles(catalog.profiles)
        setNseScripts(catalog.scripts)
        setCampaigns(c.items)
        setAssets(a.items)
      } catch (e: any) {
        setError(e.message || "Failed to load scanner configuration")
      }
    }
    load()
  }, [])

  useEffect(() => {
    if (!campaignId) {
      setTargets([])
      setTargetId("")
      return
    }
    api.campaignTargets.list(campaignId)
      .then((r: any) => {
        setTargets(r.items)
        setTargetId(r.items[0]?.id || "")
      })
      .catch((e: any) => setError(e.message || "Failed to load targets"))
  }, [campaignId])

  const update = <K extends keyof Form>(key: K, value: Form[K]) =>
    setForm((prev) => ({ ...prev, [key]: value }))

  const applyProfile = (name: string) => {
    setProfile(name)
    setValidation(null)
    const d = profiles.find((p) => p.name === name)?.defaults || {}
    setForm((prev) => ({
      ...prev,
      ports: d.ports ?? "top100",
      portList: d.port_list ?? "",
      serviceDetection: d.service_detection ?? true,
      versionIntensity: d.version_intensity ?? 5,
      osDetection: d.os_detection ?? false,
      timing: d.timing ?? 4,
      scanType: d.scan_type ?? "connect",
      nseProfile: d.nse_profile ?? "",
      extraScripts: d.nse_scripts ?? [],
      timeoutSeconds: d.timeout_seconds ?? 300,
      maxRetries: d.max_retries ?? 2,
      hostDiscovery: d.host_discovery ?? false,
      dnsResolution: d.dns_resolution ?? true,
    }))
  }

  const buildConfig = (): Record<string, any> => {
    const nse = { nse_profile: form.nseProfile || null, nse_scripts: form.extraScripts }
    if (profile === "quick") return { timeout_seconds: form.timeoutSeconds, ...nse }
    if (profile === "full") {
      return {
        timeout_seconds: form.timeoutSeconds,
        os_detection: form.osDetection,
        max_retries: form.maxRetries,
        ...nse,
      }
    }
    return {
      ports: form.ports,
      port_list: form.ports === "custom" ? form.portList : null,
      service_detection: form.serviceDetection,
      version_intensity: form.versionIntensity,
      os_detection: form.osDetection,
      timing: form.timing,
      scan_type: form.scanType,
      timeout_seconds: form.timeoutSeconds,
      max_retries: form.maxRetries,
      host_discovery: form.hostDiscovery,
      dns_resolution: form.dnsResolution,
      ...nse,
    }
  }

  const validate = useCallback(
    async (silent = false) => {
      const target = mode === "campaign" ? { campaign_target_id: targetId } : { asset_id: assetId }
      if (!Object.values(target)[0]) {
        setValidation(null)
        return
      }
      if (!silent) setValidating(true)
      try {
        const result = await api.nmap.validate({ profile, config: buildConfig(), ...target })
        setValidation(result)
        setError(null)
      } catch (e: any) {
        setValidation(null)
        setError(e.message || "Validation failed")
      } finally {
        setValidating(false)
      }
      // eslint-disable-next-line react-hooks/exhaustive-deps
    },
    [mode, targetId, assetId, profile, JSON.stringify(form)]
  )

  useEffect(() => {
    if (!acknowledged) return
    const t = setTimeout(() => validate(), 400)
    return () => clearTimeout(t)
  }, [acknowledged, validate])

  const activeTarget = useMemo(() => {
    if (mode === "campaign") {
      const found = targets.find((t) => t.id === targetId)
      return found ? { id: found.id, label: found.target } : null
    }
    const found = assets.find((a) => a.id === assetId)
    return found ? { id: found.id, label: found.identifier } : null
  }, [mode, targets, targetId, assets, assetId])

  const targetProvided = Boolean(mode === "campaign" ? targetId : assetId)
  const errors: string[] = validation?.errors || []
  const warnings: string[] = validation?.warnings || []
  const canSubmit = Boolean(acknowledged && validation?.valid && targetProvided && !submitting)

  const submit = async () => {
    setSubmitting(true)
    setError(null)
    try {
      const target = mode === "campaign" ? { campaign_target_id: targetId } : { asset_id: assetId }
      const result = await api.nmap.start({
        ...target,
        profile,
        config: buildConfig(),
        authorization_acknowledged: acknowledged,
      })
      router.push(`/scans/${result.scan_job_id}`)
    } catch (e: any) {
      setError(e.message || "Failed to start scan")
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <DashboardShell
      title="New Nmap Scan"
      description="Configure and authorize a host/network assessment. All options are validated server-side; raw command input is never accepted."
    >
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-5 lg:col-span-2">
          {/* ------------------------------ target ------------------------------ */}
          <section className="rounded-lg border border-gray-200 bg-white p-5">
            <h3 className="mb-3 text-sm font-semibold text-gray-900">Target</h3>
            <div className="mb-4 flex gap-2">
              <button
                onClick={() => { setMode("campaign"); setValidation(null) }}
                className={`rounded px-3 py-1.5 text-xs font-medium ${mode === "campaign" ? "bg-gray-900 text-white" : "border border-gray-300 text-gray-600"}`}
              >
                Campaign target
              </button>
              <button
                onClick={() => { setMode("asset"); setValidation(null) }}
                className={`rounded px-3 py-1.5 text-xs font-medium ${mode === "asset" ? "bg-gray-900 text-white" : "border border-gray-300 text-gray-600"}`}
              >
                Asset
              </button>
            </div>

            {mode === "campaign" ? (
              <div className="space-y-3">
                <label className="block text-sm">
                  <span className="mb-1 block text-gray-700">Campaign</span>
                  <select
                    value={campaignId}
                    onChange={(e) => { setCampaignId(e.target.value); setTargetId(""); setValidation(null) }}
                    className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
                  >
                    <option value="">Select a campaign…</option>
                    {campaigns.map((c) => (
                      <option key={c.id} value={c.id}>{c.name} ({c.target_count} targets)</option>
                    ))}
                  </select>
                </label>
                {targets.length > 0 && (
                  <label className="block text-sm">
                    <span className="mb-1 block text-gray-700">Target</span>
                    <select
                      value={targetId}
                      onChange={(e) => { setTargetId(e.target.value); setValidation(null) }}
                      className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
                    >
                      <option value="">Select a target…</option>
                      {targets.map((t) => (
                        <option key={t.id} value={t.id}>{t.title} — {t.target}</option>
                      ))}
                    </select>
                  </label>
                )}
                {campaignId && targets.length === 0 && (
                  <p className="text-xs text-gray-500">
                    This campaign has no targets yet.{" "}
                    <Link className="text-blue-600 underline" href={`/campaigns/${campaignId}`}>Add targets</Link>
                  </p>
                )}
              </div>
            ) : (
              <div className="space-y-3">
                <label className="block text-sm">
                  <span className="mb-1 block text-gray-700">Asset</span>
                  <select
                    value={assetId}
                    onChange={(e) => { setAssetId(e.target.value); setValidation(null) }}
                    className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
                  >
                    <option value="">Select an asset…</option>
                    {assets.map((a) => (
                      <option key={a.id} value={a.id}>{a.name} — {a.identifier} ({a.asset_type.replace("_", " ")})</option>
                    ))}
                  </select>
                </label>
                <p className="text-xs text-gray-500">
                  Only assets already registered here can be scanned. Add new assets on the Assets page.
                </p>
              </div>
            )}

            {activeTarget && (
              <div className="mt-3 rounded bg-gray-50 p-3 text-xs text-gray-700">
                <div className="font-medium">Selected target</div>
                <div className="font-mono">{activeTarget.label}</div>
              </div>
            )}
          </section>

          {/* ------------------------------ profile ------------------------------ */}
          <section className="rounded-lg border border-gray-200 bg-white p-5">
            <h3 className="mb-3 text-sm font-semibold text-gray-900">Scan profile</h3>
            <div className="grid gap-3 sm:grid-cols-3">
              {profiles.map((p) => (
                <button
                  key={p.name}
                  onClick={() => applyProfile(p.name)}
                  className={`rounded-lg border p-3 text-left text-sm ${profile === p.name ? "border-gray-900 bg-gray-50" : "border-gray-200 hover:border-gray-400"}`}
                >
                  <div className="font-medium text-gray-900">{p.label}</div>
                  <div className="mt-1 text-xs text-gray-600">{p.description}</div>
                  <div className="mt-2 text-xs text-gray-500">
                    Timeout {Math.round(p.max_timeout_seconds / 60)} min max
                  </div>
                </button>
              ))}
            </div>
          </section>

          {/* -------------------------- profile options -------------------------- */}
          {profile !== "custom" && (
            <section className="rounded-lg border border-gray-200 bg-white p-5">
              <h3 className="mb-3 text-sm font-semibold text-gray-900">Profile options</h3>
              <div className="grid gap-4 sm:grid-cols-2">
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Timeout (seconds)</span>
                  <input type="number" min={30} max={3600} value={form.timeoutSeconds} onChange={(e) => { update("timeoutSeconds", Number(e.target.value)); setValidation(null) }} className="w-full rounded border border-gray-300 px-3 py-2 text-sm" />
                </label>
                {profile === "full" && (
                  <label className="flex items-end gap-2 text-sm">
                    <input type="checkbox" checked={form.osDetection} onChange={(e) => { update("osDetection", e.target.checked); setValidation(null) }} />
                    <span className="text-gray-700">OS detection</span>
                  </label>
                )}
              </div>
            </section>
          )}

          {profile === "custom" && (
            <section className="rounded-lg border border-gray-200 bg-white p-5">
              <h3 className="mb-3 text-sm font-semibold text-gray-900">Custom options</h3>
              <div className="grid gap-4 sm:grid-cols-2">
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Ports</span>
                  <select value={form.ports} onChange={(e) => { update("ports", e.target.value); setValidation(null) }} className="w-full rounded border border-gray-300 px-3 py-2 text-sm">
                    <option value="top100">Top 100</option>
                    <option value="top1000">Top 1000</option>
                    <option value="all">All (1-65535)</option>
                    <option value="custom">Custom list</option>
                  </select>
                </label>
                {form.ports === "custom" && (
                  <label className="text-sm">
                    <span className="mb-1 block text-gray-700">Port list</span>
                    <input value={form.portList} onChange={(e) => { update("portList", e.target.value); setValidation(null) }} placeholder="22,80,443,8000-8010" className="w-full rounded border border-gray-300 px-3 py-2 font-mono text-sm" />
                  </label>
                )}
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Timing template (T2–T4)</span>
                  <select value={form.timing} onChange={(e) => { update("timing", Number(e.target.value)); setValidation(null) }} className="w-full rounded border border-gray-300 px-3 py-2 text-sm">
                    <option value={2}>T2 — polite</option>
                    <option value={3}>T3 — normal</option>
                    <option value={4}>T4 — aggressive</option>
                  </select>
                </label>
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Scan technique</span>
                  <select value={form.scanType} onChange={(e) => { update("scanType", e.target.value); setValidation(null) }} className="w-full rounded border border-gray-300 px-3 py-2 text-sm">
                    <option value="connect">TCP connect (-sT)</option>
                    <option value="syn">SYN (-sS, privileged worker)</option>
                  </select>
                </label>
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Version intensity (0–7)</span>
                  <input type="number" min={0} max={7} value={form.versionIntensity} onChange={(e) => { update("versionIntensity", Number(e.target.value)); setValidation(null) }} className="w-full rounded border border-gray-300 px-3 py-2 text-sm" />
                </label>
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Max retries</span>
                  <input type="number" min={1} max={3} value={form.maxRetries} onChange={(e) => { update("maxRetries", Number(e.target.value)); setValidation(null) }} className="w-full rounded border border-gray-300 px-3 py-2 text-sm" />
                </label>
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Timeout (seconds)</span>
                  <input type="number" min={30} max={3600} value={form.timeoutSeconds} onChange={(e) => { update("timeoutSeconds", Number(e.target.value)); setValidation(null) }} className="w-full rounded border border-gray-300 px-3 py-2 text-sm" />
                </label>
                <div className="flex flex-col gap-2 text-sm">
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={form.serviceDetection} onChange={(e) => { update("serviceDetection", e.target.checked); setValidation(null) }} />
                    <span className="text-gray-700">Service / version detection</span>
                  </label>
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={form.osDetection} onChange={(e) => { update("osDetection", e.target.checked); setValidation(null) }} />
                    <span className="text-gray-700">OS detection</span>
                  </label>
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={form.hostDiscovery} onChange={(e) => { update("hostDiscovery", e.target.checked); setValidation(null) }} />
                    <span className="text-gray-700">Host discovery ping</span>
                  </label>
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={form.dnsResolution} onChange={(e) => { update("dnsResolution", e.target.checked); setValidation(null) }} />
                    <span className="text-gray-700">Reverse DNS resolution</span>
                  </label>
                </div>
              </div>
            </section>
          )}

          <section className="rounded-lg border border-gray-200 bg-white p-5">
            <h3 className="mb-3 text-sm font-semibold text-gray-900">NSE scripts (allowlisted only)</h3>
            <label className="block text-sm">
              <span className="mb-1 block text-gray-700">Safe NSE profile</span>
              <select value={form.nseProfile} onChange={(e) => { update("nseProfile", e.target.value); setValidation(null) }} className="w-full rounded border border-gray-300 px-3 py-2 text-sm">
                <option value="">None</option>
                {nseProfiles.map((p) => (
                  <option key={p.name} value={p.name}>{p.label}</option>
                ))}
              </select>
            </label>
            <p className="mt-2 text-xs text-gray-500">
              {form.nseProfile
                ? nseProfiles.find((p) => p.name === form.nseProfile)?.description
                : "No NSE profile selected."}
            </p>
            <div className="mt-4">
              <span className="mb-2 block text-sm text-gray-700">Additional reviewed scripts</span>
              <div className="max-h-48 overflow-y-auto rounded border border-gray-200 p-2">
                {nseScripts.map((s) => (
                  <label key={s.script_id} className="flex items-start gap-2 py-1 text-xs">
                    <input type="checkbox" className="mt-0.5" checked={form.extraScripts.includes(s.script_id)} onChange={(e) => { update("extraScripts", e.target.checked ? [...form.extraScripts, s.script_id] : form.extraScripts.filter((x) => x !== s.script_id)); setValidation(null) }} />
                    <span className="flex-1">
                      <span className="font-mono text-gray-900">{s.script_id}</span>
                      <span className="ml-2 text-gray-600">{s.summary}</span>
                      <span className={`ml-2 rounded px-1.5 py-0.5 text-[10px] font-medium ${s.category === "vuln_check" ? "bg-orange-100 text-orange-700" : "bg-blue-100 text-blue-700"}`}>{s.category}</span>
                      {s.installed === false && <span className="ml-2 rounded bg-gray-200 px-1.5 py-0.5 text-[10px] text-gray-600">not installed</span>}
                    </span>
                  </label>
                ))}
              </div>
              <p className="mt-2 text-xs text-gray-500">Only scripts explicitly reviewed and allowlisted by the platform appear here. Brute-force, exploit and DoS scripts are never available.</p>
            </div>
          </section>
        </div>

        {/* ------------------------------ sidebar ------------------------------ */}
        <div className="space-y-5">
          <section className="rounded-lg border border-gray-200 bg-white p-5">
            <h3 className="mb-3 text-sm font-semibold text-gray-900">Validation preview</h3>
            {!targetProvided && (
              <p className="text-xs text-gray-500">Select a target to validate the configuration.</p>
            )}
            {targetProvided && !validation && (
              <p className="text-xs text-gray-500">
                {acknowledged ? "Validating…" : "Tick the authorization acknowledgement to validate."}
              </p>
            )}
            {validating && <p className="text-xs text-blue-600">Validating configuration…</p>}
            {validation && (
              <div className="space-y-3 text-xs">
                <div className={`rounded p-2 font-medium ${validation.valid ? "bg-green-50 text-green-700" : "bg-red-50 text-red-700"}`}>
                  {validation.valid ? "Configuration is valid" : "Configuration has errors"}
                </div>
                {validation.target && (
                  <div>
                    <div className="font-medium text-gray-700">Validated target</div>
                    <div className="font-mono text-gray-900">{validation.target}</div>
                    <div className="text-gray-500">Type: {validation.target_kind}</div>
                  </div>
                )}
                {errors.length > 0 && (
                  <ul className="list-inside list-disc space-y-1 text-red-700">
                    {errors.map((e, i) => <li key={i}>{e}</li>)}
                  </ul>
                )}
                {warnings.length > 0 && (
                  <ul className="list-inside list-disc space-y-1 text-yellow-700">
                    {warnings.map((w, i) => <li key={i}>{w}</li>)}
                  </ul>
                )}
                {validation.argv_preview?.length > 0 && (
                  <div>
                    <div className="mb-1 font-medium text-gray-700">Command preview</div>
                    <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-gray-900 p-2 text-[10px] text-green-300">
                      {validation.argv_preview.join(" ")}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </section>

          <section className="rounded-lg border border-orange-200 bg-orange-50 p-5">
            <h3 className="mb-2 text-sm font-semibold text-orange-900">Authorization</h3>
            <label className="flex items-start gap-2 text-xs text-orange-900">
              <input type="checkbox" checked={acknowledged} onChange={(e) => { setAcknowledged(e.target.checked); if (!e.target.checked) setValidation(null) }} className="mt-0.5" />
              <span>
                I confirm that I own <strong>{activeTarget ? activeTarget.label : "this target"}</strong> or have explicit written permission to perform an authorized vulnerability assessment against it.
              </span>
            </label>
            <p className="mt-2 text-[10px] text-orange-800">
              The scan is recorded as authorized with a timestamp. Unauthorized scanning of third-party systems is illegal.
            </p>
          </section>

          <button
            onClick={submit}
            disabled={!canSubmit}
            className="w-full rounded-md bg-green-600 px-4 py-3 text-sm font-medium text-white hover:bg-green-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {submitting ? "Starting…" : "Start Nmap scan"}
          </button>
          {error && <div className="rounded border border-red-200 bg-red-50 p-3 text-xs text-red-700">{error}</div>}
          <p className="text-xs text-gray-500">
            The scan runs asynchronously in the Celery worker. You can navigate away without interrupting it.
          </p>
        </div>
      </div>
    </DashboardShell>
  )
}

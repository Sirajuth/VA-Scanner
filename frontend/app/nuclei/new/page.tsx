"use client"

import { useRouter } from "next/navigation"
import { useCallback, useEffect, useMemo, useState } from "react"
import DashboardShell from "@/components/DashboardShell"
import { api } from "@/app/api"

type Profile = {
  name: string
  label: string
  description: string
  min_timeout_seconds: number
  max_timeout_seconds: number
  allowed_overrides: string[]
  defaults: Record<string, any>
}

type Asset = { id: string; name: string; identifier: string; asset_type: string }

const SEVERITIES = ["critical", "high", "medium", "low", "info"]

export default function NewNucleiScanPage() {
  const router = useRouter()
  const [profiles, setProfiles] = useState<Profile[]>([])
  const [assets, setAssets] = useState<Asset[]>([])
  const [profile, setProfile] = useState("quick")
  const [assetId, setAssetId] = useState("")
  const [severities, setSeverities] = useState<string[]>([])
  const [rateLimit, setRateLimit] = useState<number | "">("")
  const [concurrency, setConcurrency] = useState<number | "">("")
  const [timeoutSeconds, setTimeoutSeconds] = useState<number | "">("")
  const [templateIds, setTemplateIds] = useState("")
  const [acknowledged, setAcknowledged] = useState(false)
  const [validation, setValidation] = useState<any>(null)
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const [profilesResult, assetsResult] = await Promise.all([
        api.nuclei.profiles(),
        api.assets.list({ per_page: 100 }),
      ])
      setProfiles(profilesResult.profiles)
      setAssets(assetsResult.items)
      setRateLimit(profilesResult.defaults.rate_limit ?? "")
      setConcurrency(profilesResult.defaults.concurrency ?? "")
      setSeverities(profilesResult.defaults.severities ?? [])
      setTimeoutSeconds(profilesResult.defaults.timeout_seconds ?? "")
    } catch (e: any) {
      setError(e.message || "Failed to load Nuclei configuration")
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const selectedProfile = useMemo(
    () => profiles.find((p) => p.name === profile),
    [profiles, profile]
  )

  const buildConfig = () => {
    const config: Record<string, any> = {}
    const allowed = new Set(selectedProfile?.allowed_overrides || [])
    if (allowed.has("severities") && severities.length) config.severities = severities
    if (allowed.has("rate_limit") && rateLimit !== "") config.rate_limit = Number(rateLimit)
    if (allowed.has("concurrency") && concurrency !== "") config.concurrency = Number(concurrency)
    if (allowed.has("timeout_seconds") && timeoutSeconds !== "")
      config.timeout_seconds = Number(timeoutSeconds)
    const ids = templateIds
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    if (allowed.has("template_ids") && ids.length) config.template_ids = ids
    return config
  }

  const validate = useCallback(async () => {
    if (!assetId) {
      setValidation(null)
      return
    }
    try {
      const result = await api.nuclei.validate({
        profile,
        config: buildConfig(),
        asset_id: assetId,
      })
      setValidation(result)
      setError(null)
    } catch (e: any) {
      setError(e.message || "Validation failed")
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [assetId, profile, severities, rateLimit, concurrency, timeoutSeconds, templateIds])

  useEffect(() => {
    const timer = setTimeout(validate, 400)
    return () => clearTimeout(timer)
  }, [validate])

  const targetProvided = Boolean(assetId)
  const errors: string[] = validation?.errors || []
  const warnings: string[] = validation?.warnings || []
  const canStart =
    acknowledged && validation?.valid && targetProvided && !starting

  const submit = async () => {
    setStarting(true)
    setError(null)
    try {
      const result = await api.nuclei.start({
        asset_id: assetId,
        profile,
        config: buildConfig(),
        authorization_acknowledged: acknowledged,
      })
      router.push(`/nuclei/${result.scan_job_id}`)
    } catch (e: any) {
      setError(e.message || "Failed to start scan")
    } finally {
      setStarting(false)
    }
  }

  const toggleSeverity = (sev: string) => {
    setSeverities((prev) =>
      prev.includes(sev) ? prev.filter((s) => s !== sev) : [...prev, sev]
    )
  }

  return (
    <DashboardShell
      title="New Nuclei Scan"
      description="Configure a template-based vulnerability assessment. All options are validated server-side; raw command-line arguments are never accepted."
    >
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-5 lg:col-span-2">
          <section className="rounded-lg border border-gray-200 bg-white p-5">
            <h3 className="mb-3 text-sm font-semibold text-gray-900">Target</h3>
            <label className="block text-sm">
              <span className="mb-1 block text-gray-700">Asset</span>
              <select
                value={assetId}
                onChange={(e) => {
                  setAssetId(e.target.value)
                  setValidation(null)
                }}
                className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
              >
                <option value="">Select an asset…</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} — {a.identifier} ({a.asset_type.replace("_", " ")})
                  </option>
                ))}
              </select>
            </label>
            <p className="mt-2 text-xs text-gray-500">
              Only assets already registered here can be scanned. Add new assets on the Assets page.
            </p>
          </section>

          <section className="rounded-lg border border-gray-200 bg-white p-5">
            <h3 className="mb-3 text-sm font-semibold text-gray-900">Scan profile</h3>
            <div className="grid gap-3 sm:grid-cols-2">
              {profiles.map((p) => (
                <button
                  key={p.name}
                  onClick={() => {
                    setProfile(p.name)
                    setValidation(null)
                  }}
                  className={`rounded-lg border p-3 text-left text-sm ${
                    profile === p.name
                      ? "border-gray-900 bg-gray-50"
                      : "border-gray-200 hover:border-gray-400"
                  }`}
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

          <section className="rounded-lg border border-gray-200 bg-white p-5">
            <h3 className="mb-3 text-sm font-semibold text-gray-900">Options</h3>
            <div className="space-y-4">
              <div>
                <span className="mb-2 block text-sm text-gray-700">Severity levels</span>
                <div className="flex flex-wrap gap-3">
                  {SEVERITIES.map((sev) => (
                    <label key={sev} className="flex items-center gap-2 text-sm">
                      <input
                        type="checkbox"
                        checked={severities.includes(sev)}
                        onChange={() => toggleSeverity(sev)}
                      />
                      <span className="text-gray-700 capitalize">{sev}</span>
                    </label>
                  ))}
                </div>
              </div>
              <div className="grid gap-4 sm:grid-cols-3">
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Rate limit</span>
                  <input
                    type="number" min={1} max={150} value={rateLimit}
                    onChange={(e) => setRateLimit(e.target.value === "" ? "" : Number(e.target.value))}
                    className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
                  />
                </label>
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Concurrency</span>
                  <input
                    type="number" min={1} max={10} value={concurrency}
                    onChange={(e) => setConcurrency(e.target.value === "" ? "" : Number(e.target.value))}
                    className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
                  />
                </label>
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Timeout (seconds)</span>
                  <input
                    type="number" min={60} max={3600} value={timeoutSeconds}
                    onChange={(e) => setTimeoutSeconds(e.target.value === "" ? "" : Number(e.target.value))}
                    className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
                  />
                </label>
              </div>
              <label className="block text-sm">
                <span className="mb-1 block text-gray-700">
                  Template IDs (comma or space separated, optional)
                </span>
                <input
                  value={templateIds}
                  onChange={(e) => setTemplateIds(e.target.value)}
                  placeholder="CVE-2021-44228, nginx-version"
                  className="w-full rounded border border-gray-300 px-3 py-2 font-mono text-sm"
                />
              </label>
            </div>
          </section>
        </div>

        <div className="space-y-5">
          <section className="rounded-lg border border-gray-200 bg-white p-5">
            <h3 className="mb-3 text-sm font-semibold text-gray-900">Validation preview</h3>
            {!targetProvided && (
              <p className="text-xs text-gray-500">Select a target to validate the configuration.</p>
            )}
            {validation && (
              <div className="space-y-3 text-xs">
                <div
                  className={`rounded p-2 font-medium ${
                    validation.valid ? "bg-green-50 text-green-700" : "bg-red-50 text-red-700"
                  }`}
                >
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
                    {errors.map((e, i) => (
                      <li key={i}>{e}</li>
                    ))}
                  </ul>
                )}
                {warnings.length > 0 && (
                  <ul className="list-inside list-disc space-y-1 text-yellow-700">
                    {warnings.map((w, i) => (
                      <li key={i}>{w}</li>
                    ))}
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
              <input
                type="checkbox"
                checked={acknowledged}
                onChange={(e) => {
                  setAcknowledged(e.target.checked)
                  if (!e.target.checked) setValidation(null)
                }}
                className="mt-0.5"
              />
              <span>
                I confirm that I own this target or have explicit written permission to
                perform an authorized vulnerability assessment against it.
              </span>
            </label>
            <p className="mt-2 text-[10px] text-orange-800">
              The scan is recorded as authorized with a timestamp. Unauthorized scanning
              of third-party systems is illegal.
            </p>
          </section>

          <button
            onClick={submit}
            disabled={!canStart}
            className="w-full rounded-md bg-green-600 px-4 py-3 text-sm font-medium text-white hover:bg-green-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {starting ? "Starting…" : "Start Nuclei scan"}
          </button>
          {error && (
            <div className="rounded border border-red-200 bg-red-50 p-3 text-xs text-red-700">
              {error}
            </div>
          )}
          <p className="text-xs text-gray-500">
            The scan runs asynchronously in the Celery worker. You can navigate away
            without interrupting it.
          </p>
        </div>
      </div>
    </DashboardShell>
  )
}
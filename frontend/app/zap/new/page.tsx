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
  default_scan_mode: string
  allows_active: boolean
  allowed_overrides: string[]
  defaults: Record<string, any>
}

type Asset = { id: string; name: string; identifier: string; asset_type: string }

export default function NewZapScanPage() {
  const router = useRouter()
  const [profiles, setProfiles] = useState<Profile[]>([])
  const [assets, setAssets] = useState<Asset[]>([])
  const [profile, setProfile] = useState("quick")
  const [assetId, setAssetId] = useState("")
  const [enableSpider, setEnableSpider] = useState(true)
  const [enableAjax, setEnableAjax] = useState(false)
  const [enableActive, setEnableActive] = useState(false)
  const [maxUrls, setMaxUrls] = useState<number | "">("")
  const [maxDepth, setMaxDepth] = useState<number | "">("")
  const [crawlDuration, setCrawlDuration] = useState<number | "">("")
  const [activeDuration, setActiveDuration] = useState<number | "">("")
  const [timeoutSeconds, setTimeoutSeconds] = useState<number | "">("")
  const [requestRate, setRequestRate] = useState<number | "">("")
  const [openapiUrl, setOpenapiUrl] = useState("")
  const [acknowledged, setAcknowledged] = useState(false)
  const [activeConfirmed, setActiveConfirmed] = useState(false)
  const [validation, setValidation] = useState<any>(null)
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const [profilesResult, assetsResult] = await Promise.all([
        api.zap.profiles(),
        api.assets.list({ per_page: 100 }),
      ])
      setProfiles(profilesResult.profiles)
      setAssets(assetsResult.items)
      setMaxUrls(profilesResult.defaults.max_urls ?? "")
      setMaxDepth(profilesResult.defaults.max_depth ?? "")
      setCrawlDuration(profilesResult.defaults.max_crawl_duration_seconds ?? "")
      setActiveDuration(profilesResult.defaults.max_active_scan_duration_seconds ?? "")
      setTimeoutSeconds(profilesResult.defaults.timeout_seconds ?? "")
    } catch (e: any) {
      setError(e.message || "Failed to load ZAP configuration")
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const selectedProfile = useMemo(
    () => profiles.find((p) => p.name === profile),
    [profiles, profile]
  )
  const allowsActive = Boolean(selectedProfile?.allows_active)

  // Active scanning requires BOTH the profile to allow it and an explicit toggle.
  const effectiveActive = allowsActive && enableActive

  const buildConfig = () => {
    const config: Record<string, any> = {}
    const allowed = new Set(selectedProfile?.allowed_overrides || [])
    config.enable_spider = enableSpider
    config.enable_active_scan = effectiveActive
    if (effectiveActive) config.scan_mode = "active"
    if (allowed.has("enable_ajax_spider")) config.enable_ajax_spider = enableAjax
    if (allowed.has("max_urls") && maxUrls !== "") config.max_urls = Number(maxUrls)
    if (allowed.has("max_depth") && maxDepth !== "") config.max_depth = Number(maxDepth)
    if (allowed.has("max_crawl_duration_seconds") && crawlDuration !== "")
      config.max_crawl_duration_seconds = Number(crawlDuration)
    if (allowed.has("max_active_scan_duration_seconds") && activeDuration !== "")
      config.max_active_scan_duration_seconds = Number(activeDuration)
    if (allowed.has("timeout_seconds") && timeoutSeconds !== "")
      config.timeout_seconds = Number(timeoutSeconds)
    if (allowed.has("request_rate") && requestRate !== "")
      config.request_rate = Number(requestRate)
    return config
  }

  const validate = useCallback(async () => {
    if (!assetId) {
      setValidation(null)
      return
    }
    try {
      const result = await api.zap.validate({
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
  }, [assetId, profile, enableSpider, enableAjax, enableActive, maxUrls, maxDepth, crawlDuration, activeDuration, timeoutSeconds, requestRate])

  useEffect(() => {
    const timer = setTimeout(validate, 400)
    return () => clearTimeout(timer)
  }, [validate])

  const targetProvided = Boolean(assetId)
  const errors: string[] = validation?.errors || []
  const warnings: string[] = validation?.warnings || []
  const canStart =
    acknowledged &&
    validation?.valid &&
    targetProvided &&
    !starting &&
    (!effectiveActive || activeConfirmed)

  const submit = async () => {
    setStarting(true)
    setError(null)
    try {
      const body: any = {
        asset_id: assetId,
        profile,
        config: buildConfig(),
        authorization_acknowledged: acknowledged,
        active_scan_confirmed: effectiveActive,
      }
      if (openapiUrl.trim()) {
        const imp = await api.zap.openapiImport({
          asset_id: assetId,
          openapi_url: openapiUrl.trim(),
        })
        body.config.openapi_url = imp.validated_url || openapiUrl.trim()
      }
      const result = await api.zap.start(body)
      router.push(`/zap/${result.scan_job_id}`)
    } catch (e: any) {
      setError(e.message || "Failed to start scan")
    } finally {
      setStarting(false)
    }
  }

  return (
    <DashboardShell
      title="New ZAP Scan"
      description="Configure a Dynamic Application Security Test. All options are validated server-side; raw ZAP API calls and command-line arguments are never accepted."
    >
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-5 lg:col-span-2">
          <section className="rounded-lg border border-gray-200 bg-white p-5">
            <h3 className="mb-3 text-sm font-semibold text-gray-900">Target</h3>
            <label className="block text-sm">
              <span className="mb-1 block text-gray-700">Asset (web application)</span>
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
              Only registered assets with an http(s) URL can be scanned. Crawling and
              scanning are restricted to the authorized host.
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
                    if (!p.allows_active) setEnableActive(false)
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
                    {p.allows_active
                      ? "Passive crawl + analysis by default · active opt-in"
                      : "Passive crawl + analysis only"} · max{" "}
                    {Math.round(p.max_timeout_seconds / 60)} min
                  </div>
                </button>
              ))}
            </div>
          </section>

          <section className="rounded-lg border border-gray-200 bg-white p-5">
            <h3 className="mb-3 text-sm font-semibold text-gray-900">Crawl & scan options</h3>
            <div className="space-y-3">
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={enableSpider}
                  onChange={(e) => setEnableSpider(e.target.checked)}
                />
                <span className="text-gray-700">Standard Spider (crawl the target)</span>
              </label>
              {selectedProfile?.allowed_overrides.includes("enable_ajax_spider") && (
                <label className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={enableAjax}
                    onChange={(e) => setEnableAjax(e.target.checked)}
                  />
                  <span className="text-gray-700">AJAX Spider (JavaScript-driven apps)</span>
                </label>
              )}
              {allowsActive && (
                <label className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={enableActive}
                    onChange={(e) => {
                      setEnableActive(e.target.checked)
                      if (!e.target.checked) setActiveConfirmed(false)
                      setValidation(null)
                    }}
                  />
                  <span className="text-gray-700">
                    Active scanning (controlled attack) — requires confirmation below
                  </span>
                </label>
              )}
              <div className="grid gap-4 sm:grid-cols-3">
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Max URLs</span>
                  <input
                    type="number" min={1} max={5000} value={maxUrls}
                    onChange={(e) => setMaxUrls(e.target.value === "" ? "" : Number(e.target.value))}
                    className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
                  />
                </label>
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Max depth</span>
                  <input
                    type="number" min={1} max={50} value={maxDepth}
                    onChange={(e) => setMaxDepth(e.target.value === "" ? "" : Number(e.target.value))}
                    className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
                  />
                </label>
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Crawl duration (s)</span>
                  <input
                    type="number" min={10} max={3600} value={crawlDuration}
                    onChange={(e) => setCrawlDuration(e.target.value === "" ? "" : Number(e.target.value))}
                    className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
                  />
                </label>
                {allowsActive && (
                  <label className="text-sm">
                    <span className="mb-1 block text-gray-700">Active scan duration (s)</span>
                    <input
                      type="number" min={0} max={3600} value={activeDuration}
                      onChange={(e) => setActiveDuration(e.target.value === "" ? "" : Number(e.target.value))}
                      className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
                    />
                  </label>
                )}
                <label className="text-sm">
                  <span className="mb-1 block text-gray-700">Timeout (s)</span>
                  <input
                    type="number" min={60} max={7200} value={timeoutSeconds}
                    onChange={(e) => setTimeoutSeconds(e.target.value === "" ? "" : Number(e.target.value))}
                    className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
                  />
                </label>
                {selectedProfile?.allowed_overrides.includes("request_rate") && (
                  <label className="text-sm">
                    <span className="mb-1 block text-gray-700">Request rate (0=auto)</span>
                    <input
                      type="number" min={0} max={1000} value={requestRate}
                      onChange={(e) => setRequestRate(e.target.value === "" ? "" : Number(e.target.value))}
                      className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
                    />
                  </label>
                )}
              </div>
              <label className="block text-sm">
                <span className="mb-1 block text-gray-700">
                  OpenAPI document URL (optional)
                </span>
                <input
                  value={openapiUrl}
                  onChange={(e) => setOpenapiUrl(e.target.value)}
                  placeholder="https://target/openapi.json"
                  className="w-full rounded border border-gray-300 px-3 py-2 font-mono text-sm"
                />
              </label>
              <p className="text-xs text-gray-500">
                Importing an OpenAPI document never starts a scan by itself; you must
                start the scan explicitly. Only endpoints within the authorized scope
                are scanned.
              </p>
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
                {validation.scope?.host && (
                  <div>
                    <div className="font-medium text-gray-700">Authorized scope</div>
                    <div className="font-mono text-gray-900">{validation.scope.host}</div>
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

            {effectiveActive && (
              <label className="mt-3 flex items-start gap-2 text-xs text-red-900">
                <input
                  type="checkbox"
                  checked={activeConfirmed}
                  onChange={(e) => setActiveConfirmed(e.target.checked)}
                  className="mt-0.5"
                />
                <span className="font-medium">
                  <span className="font-semibold text-red-700">ACTIVE SCAN WARNING:</span> I
                  understand active scanning sends attack payloads to this application and
                  may modify data or disrupt the service. I explicitly confirm I want to
                  run active scanning against this target.
                </span>
              </label>
            )}
            <p className="mt-2 text-[10px] text-orange-800">
              Authorization is recorded with a timestamp. The backend enforces both the
              authorization and the active-scan confirmation. Unauthorized scanning of
              third-party systems is illegal.
            </p>
          </section>

          <button
            onClick={submit}
            disabled={!canStart}
            className="w-full rounded-md bg-green-600 px-4 py-3 text-sm font-medium text-white hover:bg-green-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {starting
              ? "Starting…"
              : `Start ZAP scan (${effectiveActive ? "crawl + active attack" : "crawl + passive analysis"})`}
          </button>
          {error && (
            <div className="rounded border border-red-200 bg-red-50 p-3 text-xs text-red-700">
              {error}
            </div>
          )}
          <p className="text-xs text-gray-500">
            The scan runs asynchronously in the Celery worker and communicates with a
            dedicated ZAP service. You can navigate away without interrupting it.
          </p>
        </div>
      </div>
    </DashboardShell>
  )
}

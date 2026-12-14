"use client"

import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { useCallback, useEffect, useMemo, useState } from "react"
import { api, getErrorMessage } from "@/app/api"
import BulkTargetInput, { type BulkResult } from "@/components/BulkTargetInput"
import Modal from "@/components/Modal"
import { useToast } from "@/components/Toast"

type Campaign = { id: string; name: string; target_count: number }
type Target = { id: string; title: string; target: string }
type Asset = { id: string; name: string; identifier: string; asset_type: string }
type SourceMode = "campaign" | "asset" | "manual"

type Preview = {
  valid: boolean
  error: string | null
  target?: string
  normalized?: string
  target_type: string | null
  scanners: string[]
  skipped: Array<{ scanner_type: string; reason: string }>
}

type AssessmentResult = {
  assessment_name: string
  assessment_id: string
  target: string
  target_name: string
  target_type: string
  scanners_selected: string[]
  scanners_skipped: Array<{ scanner_type: string; reason: string }>
  warnings: string[]
  jobs: Array<{
    id: string
    scanner_type: string
    scanner_label: string
    status: string
    display_name: string
  }>
  errors: string[]
}

const SCANNER_LABELS: Record<string, string> = { nmap: "Nmap", nuclei: "Nuclei", zap: "ZAP" }
const TYPE_LABELS: Record<string, string> = {
  host_network: "Host / Network",
  web_application: "Web Application",
  invalid: "Invalid target",
}

export default function AssessmentForm() {
  const searchParams = useSearchParams()
  const toast = useToast()
  const preselectAssetId = searchParams.get("asset") || ""
  const preselectCampaignId = searchParams.get("campaign") || ""
  const preselectTargetId = searchParams.get("target") || ""
  const [mode, setMode] = useState<SourceMode>(
    preselectAssetId ? "asset" : preselectTargetId ? "campaign" : "manual",
  )
  const [campaigns, setCampaigns] = useState<Campaign[]>([])
  const [assets, setAssets] = useState<Asset[]>([])
  const [campaignId, setCampaignId] = useState(preselectCampaignId)
  const [targets, setTargets] = useState<Target[]>([])
  const [targetId, setTargetId] = useState(preselectTargetId)
  const [assetId, setAssetId] = useState(preselectAssetId)
  const [manualText, setManualText] = useState("")
  const [manualResult, setManualResult] = useState<BulkResult | null>(null)
  const [profile, setProfile] = useState("quick")
  const [acknowledged, setAcknowledged] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [result, setResult] = useState<AssessmentResult | null>(null)
  const [error, setError] = useState<string | null>(null)
  // Failure of the optional campaigns/assets preload is a non-blocking notice,
  // NOT a submit failure: the user has not attempted anything yet, so it must
  // never open the page-blocking error modal.
  const [loadError, setLoadError] = useState<string | null>(null)
  const [listLoaded, setListLoaded] = useState(false)
  const [preview, setPreview] = useState<Preview | null>(null)
  const [previewing, setPreviewing] = useState(false)

  // Campaigns/assets are only needed for the asset & campaign target modes.
  // The default mode is "manual", so avoid the preload entirely there.
  useEffect(() => {
    if (mode !== "asset" && mode !== "campaign") return
    if (listLoaded) return
    let cancelled = false
    const load = async () => {
      try {
        const [c, a] = await Promise.all([
          api.campaigns.list({ per_page: 100 }),
          api.assets.list({ per_page: 200 }),
        ])
        if (cancelled) return
        setCampaigns(c.items)
        setAssets(a.items)
        setLoadError(null)
        setListLoaded(true)
      } catch (e) {
        if (!cancelled) setLoadError(getErrorMessage(e, "Failed to load assets and campaigns."))
      }
    }
    load()
    return () => { cancelled = true }
  }, [mode, listLoaded])

  useEffect(() => {
    if (!campaignId) {
      setTargets([])
      setTargetId("")
      return
    }
    let cancelled = false
    api.campaignTargets
      .list(campaignId)
      .then((r: any) => {
        if (cancelled) return
        const items = (r.items || []) as Target[]
        setTargets(items)
        setTargetId((current) => items.some((item) => item.id === current) ? current : items[0]?.id || "")
      })
      .catch((e: unknown) => {
        if (!cancelled) setLoadError(getErrorMessage(e, "Failed to load campaign targets."))
      })
    return () => { cancelled = true }
  }, [campaignId])

  const activeTarget = useMemo(() => {
    if (mode === "campaign") {
      const found = targets.find((item) => item.id === targetId)
      return found ? { name: found.title, value: found.target } : null
    }
    if (mode === "asset") {
      const found = assets.find((item) => item.id === assetId)
      return found ? { name: found.name, value: found.identifier } : null
    }
    if (!manualResult?.valid || manualResult.parsed.length !== 1) return null
    return { name: manualResult.parsed[0].name, value: manualResult.parsed[0].target }
  }, [mode, targets, targetId, assets, assetId, manualResult])

  const validateManualTarget = useCallback(
    (input: string) => api.campaignTargets.validateByType("combined", input),
    [],
  )
  const handleManualResult = useCallback((next: BulkResult | null) => setManualResult(next), [])

  useEffect(() => {
    setResult(null)
    if (!activeTarget?.value) {
      setPreview(null)
      setPreviewing(false)
      return
    }
    setPreviewing(true)
    const timer = setTimeout(() => {
      api.scans
        .previewTarget(activeTarget.value)
        .then((next) => setPreview(next))
        .catch((e: unknown) => {
          setPreview({
            valid: false,
            error: getErrorMessage(e, "Could not validate this target."),
            target_type: "invalid",
            scanners: [],
            skipped: [],
          })
        })
        .finally(() => setPreviewing(false))
    }, 300)
    return () => clearTimeout(timer)
  }, [activeTarget?.value])

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTarget || !preview?.valid || !acknowledged || submitting) return
    setSubmitting(true)
    setError(null)
    setResult(null)
    try {
      const body =
        mode === "campaign"
          ? { campaign_target_id: targetId, profile, authorization_acknowledged: acknowledged }
          : mode === "asset"
            ? { asset_id: assetId, profile, authorization_acknowledged: acknowledged }
            : {
                target: activeTarget.value,
                name: activeTarget.name,
                profile,
                authorization_acknowledged: acknowledged,
              }
      const res = (await api.scans.startAssessment(body)) as AssessmentResult
      setResult(res)
      toast.success("Assessment started.")
    } catch (e) {
      setError(getErrorMessage(e, "Failed to start the assessment."))
    } finally {
      setSubmitting(false)
    }
  }

  const scannerNames = preview?.scanners.map((scanner) => SCANNER_LABELS[scanner] || scanner) || []

  return (
    <form onSubmit={submit} className="space-y-5">
      <section className="space-y-4 rounded-lg border border-gray-200 bg-white p-5">
        <div>
          <h3 className="text-sm font-semibold text-gray-900">Target</h3>
          <p className="mt-0.5 text-xs text-gray-500">Select an existing target or enter one manually.</p>
        </div>
        {loadError && (
          <div role="status" className="rounded border border-yellow-200 bg-yellow-50 p-3 text-xs text-yellow-800">
            {loadError} You can still enter a target manually.
          </div>
        )}
        <div className="flex flex-wrap gap-2">
          {([
            ["manual", "Manual target"],
            ["asset", "Existing asset"],
            ["campaign", "Campaign target"],
          ] as Array<[SourceMode, string]>).map(([value, label]) => (
            <button
              key={value}
              type="button"
              onClick={() => { setMode(value); setAcknowledged(false) }}
              className={`rounded px-3 py-1.5 text-xs font-medium ${mode === value ? "bg-gray-900 text-white" : "border border-gray-300 text-gray-600"}`}
            >
              {label}
            </button>
          ))}
        </div>

        {mode === "manual" && (
          <BulkTargetInput
            text={manualText}
            setText={(value) => { setManualText(value); setAcknowledged(false) }}
            validateFn={validateManualTarget}
            onResult={handleManualResult}
            single
            label="Manual target"
            placeholder={'"TEST-WEB":"https://test.example.com"'}
          />
        )}

        {mode === "asset" && (
          <label className="block text-sm">
            <span className="mb-1 block text-gray-700">Asset</span>
            <select
              value={assetId}
              onChange={(e) => { setAssetId(e.target.value); setAcknowledged(false) }}
              className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
            >
              <option value="">Select an asset…</option>
              {assets.map((asset) => (
                <option key={asset.id} value={asset.id}>
                  {asset.name} — {asset.identifier} ({asset.asset_type.replace("_", " ")})
                </option>
              ))}
            </select>
          </label>
        )}

        {mode === "campaign" && (
          <div className="space-y-3">
            <label className="block text-sm">
              <span className="mb-1 block text-gray-700">Campaign</span>
              <select
                value={campaignId}
                onChange={(e) => { setCampaignId(e.target.value); setAcknowledged(false) }}
                className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
              >
                <option value="">Select a campaign…</option>
                {campaigns.map((campaign) => (
                  <option key={campaign.id} value={campaign.id}>
                    {campaign.name} ({campaign.target_count} targets)
                  </option>
                ))}
              </select>
            </label>
            {targets.length > 0 && (
              <label className="block text-sm">
                <span className="mb-1 block text-gray-700">Target</span>
                <select
                  value={targetId}
                  onChange={(e) => { setTargetId(e.target.value); setAcknowledged(false) }}
                  className="w-full rounded border border-gray-300 px-3 py-2 text-sm"
                >
                  <option value="">Select a target…</option>
                  {targets.map((target) => (
                    <option key={target.id} value={target.id}>
                      {target.title} — {target.target}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
        )}
      </section>

      {(activeTarget || previewing) && (
        <section className="rounded-lg border border-blue-200 bg-blue-50 p-4 text-sm">
          <h3 className="mb-2 text-sm font-semibold text-blue-900">Target review</h3>
          {previewing ? (
            <p className="text-blue-700">Detecting target type and applicable scanners…</p>
          ) : activeTarget && preview ? (
            <dl className="grid gap-2 sm:grid-cols-2">
              <div><dt className="text-xs text-blue-700">Name</dt><dd className="font-medium text-blue-950">{activeTarget.name}</dd></div>
              <div><dt className="text-xs text-blue-700">Target</dt><dd className="break-all font-mono text-xs text-blue-950">{activeTarget.value}</dd></div>
              <div><dt className="text-xs text-blue-700">Detected type</dt><dd className="font-medium text-blue-950">{TYPE_LABELS[preview.target_type || "invalid"] || "Unknown"}</dd></div>
              <div><dt className="text-xs text-blue-700">Applicable scanners</dt><dd className="font-medium text-blue-950">{preview.valid ? scannerNames.join(" + ") : "None"}</dd></div>
            </dl>
          ) : null}
          {preview && !preview.valid && <p role="alert" className="mt-2 text-xs text-red-700">{preview.error || "This target is not valid for assessment."}</p>}
        </section>
      )}

      <section className="rounded-lg border border-gray-200 bg-white p-5">
        <label className="block text-sm font-medium text-gray-700">
          Scan profile
          <select value={profile} onChange={(e) => setProfile(e.target.value)} className="mt-1 w-full rounded border border-gray-300 px-3 py-2 text-sm font-normal">
            <option value="quick">Quick</option>
            <option value="standard">Standard</option>
            <option value="comprehensive">Comprehensive</option>
          </select>
        </label>
      </section>

      <section className="rounded-lg border border-orange-200 bg-orange-50 p-5">
        <h3 className="mb-2 text-sm font-semibold text-orange-900">Authorization</h3>
        <label className="flex items-start gap-2 text-xs text-orange-900">
          <input type="checkbox" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} className="mt-0.5" />
          <span>
            I confirm that I own <strong>{activeTarget ? `${activeTarget.name} (${activeTarget.value})` : "this target"}</strong> or have
            explicit written permission to perform an authorized vulnerability assessment against it.
          </span>
        </label>
      </section>

      <button
        type="submit"
        disabled={!activeTarget || !preview?.valid || previewing || !acknowledged || submitting}
        className="w-full rounded-md bg-green-600 px-4 py-3 text-sm font-medium text-white hover:bg-green-700 disabled:cursor-not-allowed disabled:opacity-50"
      >
        {submitting ? "Starting…" : "Start assessment"}
      </button>

      {result && (
        <section className="rounded-lg border border-green-200 bg-green-50 p-5 text-xs">
          <div className="text-sm font-semibold text-green-900">{result.assessment_name}</div>
          <div className="mt-1 text-green-800">Target: <span className="font-mono">{result.target}</span></div>
          <div className="mt-2 flex flex-wrap gap-1">
            {result.scanners_selected.map((scanner) => (
              <span key={scanner} className="rounded bg-green-100 px-2 py-0.5 text-green-800">{SCANNER_LABELS[scanner] || scanner}</span>
            ))}
          </div>
          {result.errors.length > 0 && (
            <div className="mt-2 text-yellow-800">
              <p>Some scanner jobs could not be created:</p>
              <ul className="mt-1 list-disc space-y-0.5 pl-4">
                {result.errors.map((message) => (
                  <li key={message}>{message}</li>
                ))}
              </ul>
            </div>
          )}
          <Link href={`/individual/${result.assessment_id}`} className="mt-3 inline-flex rounded bg-green-700 px-3 py-2 font-medium text-white hover:bg-green-800">
            Monitor assessment
          </Link>
        </section>
      )}

      <Modal
        open={error !== null}
        title="Assessment could not start"
        description={error || "Please review the target and try again."}
        variant="error"
        hideConfirm
        onClose={() => setError(null)}
      />
    </form>
  )
}
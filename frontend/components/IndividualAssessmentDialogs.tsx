"use client"

import { useEffect, useState } from "react"
import { api, getErrorMessage } from "@/app/api"
import Modal from "@/components/Modal"
import { useToast } from "@/components/Toast"

export type IndividualRow = {
  assessment_id: string
  assessment_name: string
  target_name: string
  target: string
  saved_profile: string
  has_active_scan: boolean
  can_edit: boolean
  can_rerun: boolean
  can_archive: boolean
  archived_at: string | null
}

const PROFILES = ["quick", "standard", "comprehensive"]

/**
 * Shared management dialogs for an individual assessment (edit / run again /
 * archive). Both the listing and the detail page render this so actions behave
 * identically and every mutation feeds back through a toast + reload.
 */
export default function IndividualAssessmentDialogs({
  assessment,
  mode,
  onClose,
  onDone,
}: {
  assessment: IndividualRow
  mode: "edit" | "run" | "archive" | null
  onClose: () => void
  onDone: () => void | Promise<void>
}) {
  const toast = useToast()
  const [name, setName] = useState(assessment.target_name)
  const [target, setTarget] = useState(assessment.target)
  const [profile, setProfile] = useState(assessment.saved_profile || "quick")
  const [acknowledged, setAcknowledged] = useState(false)
  const [reason, setReason] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!mode) return
    setName(assessment.target_name)
    setTarget(assessment.target)
    setProfile(assessment.saved_profile || "quick")
    setAcknowledged(false)
    setReason("")
    setError(null)
  }, [mode, assessment])

  const targetChanged = target.trim().toLowerCase() !== assessment.target.trim().toLowerCase()

  const submit = async () => {
    setBusy(true)
    setError(null)
    try {
      if (mode === "edit") {
        await api.scans.individualUpdate(assessment.assessment_id, {
          name: name.trim(),
          ...(targetChanged ? { target: target.trim(), authorization_acknowledged: acknowledged } : {}),
          profile,
        })
        toast.success("Assessment updated.")
      } else if (mode === "run") {
        await api.scans.individualRun(assessment.assessment_id, {
          profile,
          authorization_acknowledged: acknowledged,
        })
        toast.success("Assessment re-run started.")
      } else if (mode === "archive") {
        await api.scans.individualArchive(assessment.assessment_id, reason.trim() || undefined)
        toast.success("Assessment archived. History is preserved.")
      }
      await onDone()
      onClose()
    } catch (e) {
      setError(getErrorMessage(e, "The action could not be completed."))
    } finally {
      setBusy(false)
    }
  }

  const canSubmit =
    mode === "archive"
      ? true
      : mode === "run"
        ? acknowledged
        : Boolean(name.trim()) && (!targetChanged || acknowledged)

  if (!mode) return null

  return (
    <Modal
      open
      title={
        mode === "edit"
          ? "Edit assessment"
          : mode === "run"
            ? "Run assessment again"
            : "Archive assessment"
      }
      description={
        mode === "edit"
          ? "Update the saved configuration. Historical scan evidence is never rewritten."
          : mode === "run"
            ? "Starts new scan jobs with the saved configuration. Previous results are kept."
            : "The assessment is removed from the active list. Scans, findings and reports are preserved."
      }
      confirmLabel={mode === "archive" ? "Archive" : mode === "run" ? "Run again" : "Save"}
      danger={mode === "archive"}
      busy={busy}
      error={error}
      onConfirm={canSubmit ? submit : undefined}
      onClose={() => { if (!busy) onClose() }}
    >
      <div className="mt-4 space-y-3">
        {mode === "archive" ? (
          <label className="block text-sm text-gray-700">
            Reason (optional)
            <input
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              maxLength={255}
              className="mt-1 w-full rounded border border-gray-300 px-3 py-2 text-sm"
              placeholder="e.g. superseded by a new assessment"
            />
          </label>
        ) : (
          <>
            {mode === "edit" && (
              <>
                <label className="block text-sm text-gray-700">
                  Assessment name
                  <input
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    maxLength={255}
                    className="mt-1 w-full rounded border border-gray-300 px-3 py-2 text-sm"
                  />
                </label>
                <label className="block text-sm text-gray-700">
                  Target
                  <input
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    className="mt-1 w-full rounded border border-gray-300 px-3 py-2 font-mono text-sm"
                  />
                </label>
              </>
            )}
            <label className="block text-sm text-gray-700">
              Scan profile
              <select
                value={profile}
                onChange={(e) => setProfile(e.target.value)}
                className="mt-1 w-full rounded border border-gray-300 px-3 py-2 text-sm"
              >
                {PROFILES.map((p) => (
                  <option key={p} value={p}>{p}</option>
                ))}
              </select>
            </label>
            <label className="flex items-start gap-2 rounded border border-orange-200 bg-orange-50 p-3 text-xs text-orange-900">
              <input
                type="checkbox"
                checked={acknowledged}
                onChange={(e) => setAcknowledged(e.target.checked)}
                className="mt-0.5"
              />
              <span>
                I confirm I am authorized to assess <strong>{target}</strong> and
                acknowledge that this action may launch scans.
              </span>
            </label>
          </>
        )}
      </div>
    </Modal>
  )
}

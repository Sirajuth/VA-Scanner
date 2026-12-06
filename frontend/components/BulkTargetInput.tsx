"use client"

import { useCallback, useEffect, useState } from "react"
import { getErrorMessage } from "@/app/api"

export type BulkParsed = { line: number; name: string; target: string }
export type BulkError = { line: number; input: string; message: string }
export type BulkResult = { valid: boolean; parsed: BulkParsed[]; errors: BulkError[] }

const DEFAULT_PLACEHOLDER = `"HOSTNAME/ASSET_NAME":"IP/DOMAIN/WEB_URL"
"TESTDEV01":"10.2.1.15"
"PROD-WEB01":"https://example.com"
"API-PRODUCTION":"api.example.com"
"MAIL-SERVER":"10.2.1.25"
"PUBLIC-WEBSITE":"https://company.co.id"`

/**
 * ONE multiline textarea for all targets (plus a parsed preview and line-level
 * errors) — exactly as required. Each line is ``"NAME":"TARGET"``. Validation is
 * performed server-side via the supplied ``validateFn`` so it reuses the real
 * target/scope rules. The textarea is never cleared on error so the user can fix
 * only the offending lines.
 */
export default function BulkTargetInput({
  text,
  setText,
  validateFn,
  label = "Targets",
  placeholder = DEFAULT_PLACEHOLDER,
  onResult,
  single = false,
}: {
  text: string
  setText: (value: string) => void
  validateFn: (input: string) => Promise<BulkResult>
  label?: string
  placeholder?: string
  onResult?: (result: BulkResult | null) => void
  single?: boolean
}) {
  const [result, setResult] = useState<BulkResult | null>(null)
  const [checking, setChecking] = useState(false)
  const [checkError, setCheckError] = useState<string | null>(null)

  const runValidation = useCallback(
    async (value: string) => {
      if (!value.trim()) {
        setResult(null)
        setCheckError(null)
        onResult?.(null)
        return
      }
      setChecking(true)
      setCheckError(null)
      try {
        const next = await validateFn(value)
        const finalResult =
          single && next.parsed.length > 1
            ? {
                ...next,
                valid: false,
                errors: [
                  ...next.errors,
                  { line: 0, input: "", message: "Enter exactly one target for an individual assessment." },
                ],
              }
            : next
        setResult(finalResult)
        onResult?.(finalResult)
      } catch (e) {
        setResult(null)
        onResult?.(null)
        setCheckError(getErrorMessage(e, "Could not validate targets."))
      } finally {
        setChecking(false)
      }
    },
    [validateFn, onResult, single],
  )

  // Debounced validation as the user types/pastes.
  useEffect(() => {
    const t = setTimeout(() => runValidation(text), 400)
    return () => clearTimeout(t)
  }, [text, runValidation])

  const parsed = result?.parsed ?? []
  const errors = result?.errors ?? []

  return (
    <div className="space-y-3">
      <label className="block text-sm font-medium text-gray-700">{label}</label>
      <textarea
        id={`bulk-targets-${label.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`}
        value={text}
        onChange={(e) => setText(e.target.value)}
        rows={9}
        spellCheck={false}
        placeholder={placeholder}
        className="w-full rounded-lg border border-gray-300 px-3 py-2 font-mono text-sm focus:outline-none focus:ring-2 focus:ring-gray-400"
        aria-label={label}
      />
      <p className="text-xs text-gray-500">
        One target per line as <code className="font-mono">&quot;NAME&quot;:&quot;TARGET&quot;</code>. Both values
        must be quoted. Blank lines are ignored.
      </p>

      {checking && <p className="text-xs text-blue-600">Validating…</p>}
      {checkError && (
        <p role="alert" className="rounded border border-red-200 bg-red-50 p-2 text-xs text-red-700">
          {checkError}
        </p>
      )}

      {errors.length > 0 && (
        <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3">
          <p className="mb-1 text-xs font-medium text-red-700">
            Fix {errors.length} invalid {errors.length === 1 ? "line" : "lines"}:
          </p>
          <ul className="list-inside list-disc space-y-0.5 text-xs text-red-700">
            {errors.map((err, i) => (
              <li key={i}>
                {err.line > 0 && <span className="font-mono">Line {err.line}: </span>}
                <span className="font-mono">{err.input}</span> — {err.message}
              </li>
            ))}
          </ul>
        </div>
      )}

      {parsed.length > 0 && (
        <div className="rounded-lg border border-gray-200">
          <div className="border-b border-gray-100 bg-gray-50 px-3 py-2 text-xs font-medium text-gray-600">
            Parsed targets ({parsed.length}) — review before submitting
          </div>
          <div className="max-h-48 overflow-y-auto">
            <table className="w-full table-fixed text-left text-xs">
              <thead>
                <tr className="text-gray-500">
                  <th className="w-[40%] px-3 py-1.5 font-medium">Name</th>
                  <th className="w-[60%] px-3 py-1.5 font-medium">Target</th>
                </tr>
              </thead>
              <tbody>
                {parsed.map((p) => (
                  <tr key={p.line} className="border-t border-gray-100">
                    <td className="truncate px-3 py-1.5 font-medium text-gray-800" title={p.name}>
                      {p.name}
                    </td>
                    <td className="truncate px-3 py-1.5 font-mono text-gray-600" title={p.target}>
                      {p.target}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}

"use client"

type Health = {
  ok?: boolean
  message?: string | null
  version?: string | null
  status?: string | null
  details?: Record<string, unknown>
}

type State = "available" | "unavailable" | "unknown" | "checking"

const STYLES: Record<State, string> = {
  available: "bg-green-100 text-green-700",
  unavailable: "bg-red-100 text-red-700",
  unknown: "bg-yellow-100 text-yellow-800",
  checking: "bg-gray-100 text-gray-600",
}

const DOT: Record<State, string> = {
  available: "bg-green-500",
  unavailable: "bg-red-500",
  unknown: "bg-yellow-400",
  checking: "bg-gray-400",
}

/**
 * Renders scanner availability using the backend's discrete ``status`` field so
 * the four states (available / unavailable / unknown / checking) are visibly
 * distinct. A probe that could not complete is shown as "unknown" — never as the
 * scanner being unavailable — and never surfaces raw exception text.
 */
export default function ScannerStatusBadge({
  scannerLabel,
  health,
}: {
  scannerLabel: string
  health: Health | null
}) {
  const state: State = !health
    ? "unknown"
    : (health.status as State) || (health.ok ? "available" : "unknown")

  const version = health?.version || "unknown"

  let label: string
  if (state === "checking") {
    label = `${scannerLabel} — checking…`
  } else if (state === "available") {
    label = `${scannerLabel} ${version} · ready`
  } else if (state === "unavailable") {
    label = `${scannerLabel} ${version} · unavailable`
  } else {
    label = `${scannerLabel} — status unknown (worker unreachable)`
  }

  return (
    <span className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-xs font-medium ${STYLES[state]}`}>
      <span aria-hidden="true" className={`h-2 w-2 rounded-full ${DOT[state]}`} />
      {label}
    </span>
  )
}
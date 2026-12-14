"use client"

import { useEffect, useId, useRef, type ReactNode } from "react"

type Variant = "danger" | "success" | "error" | "warning" | "info" | "default"

type ModalProps = {
  open: boolean
  title: string
  /** Body copy explaining the consequence of the action. */
  description: string
  /** Label for the destructive/primary confirm button. */
  confirmLabel?: string
  cancelLabel?: string
  /** Use danger styling for destructive actions. */
  danger?: boolean
  /** Visual variant (icons/accent). Defaults from ``danger``. */
  variant?: Variant
  /** When set, shows an inline error (e.g. the action failed server-side). */
  error?: string | null
  busy?: boolean
  /** Hide the confirm button (informational-only dialogs). */
  hideConfirm?: boolean
  onConfirm?: () => void
  onClose: () => void
  /** Optional custom body (e.g. form fields) rendered above the actions. */
  children?: ReactNode
}

const VARIANT_ACCENT: Record<Variant, string> = {
  danger: "bg-red-100 text-red-700",
  success: "bg-green-100 text-green-700",
  error: "bg-red-100 text-red-700",
  warning: "bg-yellow-100 text-yellow-800",
  info: "bg-blue-100 text-blue-700",
  default: "bg-gray-100 text-gray-700",
}

const VARIANT_ICON: Record<Variant, string> = {
  danger: "!",
  success: "✓",
  error: "✕",
  warning: "!",
  info: "i",
  default: "i",
}

/**
 * Accessible, animated modal dialog used for destructive confirmations and
 * important success/error/warning/info feedback. Dark translucent overlay,
 * centered panel, icon + title + message + actions. Closes on Escape/backdrop,
 * traps the confirm action while busy to prevent duplicate submissions.
 */
export default function Modal({
  open,
  title,
  description,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  danger = true,
  variant,
  error = null,
  busy = false,
  hideConfirm = false,
  onConfirm,
  onClose,
  children,
}: ModalProps) {
  const panelRef = useRef<HTMLDivElement>(null)
  const titleId = useId()
  const descriptionId = useId()
  const closeRef = useRef(onClose)
  const busyRef = useRef(busy)
  closeRef.current = onClose
  busyRef.current = busy

  useEffect(() => {
    if (!open) return
    const previousFocus = document.activeElement as HTMLElement | null
    const focusTimer = window.setTimeout(() => {
      const preferred = panelRef.current?.querySelector<HTMLElement>("[data-autofocus]")
      const firstButton = panelRef.current?.querySelector<HTMLElement>("button:not([disabled])")
      ;(preferred || firstButton || panelRef.current)?.focus()
    }, 0)
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busyRef.current) {
        e.preventDefault()
        closeRef.current()
        return
      }
      if (e.key !== "Tab" || !panelRef.current) return
      const focusable = Array.from(
        panelRef.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      )
      if (focusable.length === 0) {
        e.preventDefault()
        panelRef.current.focus()
        return
      }
      const first = focusable[0]
      const last = focusable[focusable.length - 1]
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault()
        last.focus()
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault()
        first.focus()
      }
    }
    window.addEventListener("keydown", onKey)
    return () => {
      window.clearTimeout(focusTimer)
      window.removeEventListener("keydown", onKey)
      previousFocus?.focus()
    }
  }, [open])

  if (!open) return null

  const resolved: Variant = variant ?? (danger ? "danger" : "default")
  const confirmClasses =
    resolved === "danger" || resolved === "error"
      ? "bg-red-600 text-white hover:bg-red-700"
      : resolved === "success"
        ? "bg-green-600 text-white hover:bg-green-700"
        : resolved === "warning"
          ? "bg-yellow-500 text-white hover:bg-yellow-600"
          : "bg-gray-900 text-white hover:bg-gray-800"

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm animate-[fadeIn_.15s_ease-out]"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={descriptionId}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !busy) onClose()
      }}
    >
      <div
        ref={panelRef}
        tabIndex={-1}
        className="w-full max-w-md translate-y-0 rounded-xl bg-white p-6 shadow-2xl ring-1 ring-black/5 outline-none animate-[popIn_.18s_ease-out]"
      >
        <div className="flex items-start gap-3">
          <span
            aria-hidden="true"
            className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-full text-lg font-bold ${VARIANT_ACCENT[resolved]}`}
          >
            {VARIANT_ICON[resolved]}
          </span>
          <div className="min-w-0 flex-1">
            <h2 id={titleId} className="text-lg font-semibold text-gray-900">
              {title}
            </h2>
            <p id={descriptionId} className="mt-1 text-sm text-gray-600">
              {description}
            </p>
          </div>
        </div>

        {children}

        {error && (
          <div
            role="alert"
            className="mt-4 rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-700"
          >
            {error}
          </div>
        )}

        <div className="mt-6 flex justify-end gap-3">
          <button
            type="button"
            onClick={onClose}
            data-autofocus={hideConfirm ? true : undefined}
            disabled={busy}
            className="rounded-md border border-gray-300 bg-white px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50"
          >
            {hideConfirm ? "Close" : cancelLabel}
          </button>
          {!hideConfirm && (
            <button
              type="button"
              onClick={() => onConfirm?.()}
              data-autofocus={hideConfirm ? undefined : true}
              disabled={busy || !onConfirm}
              className={`rounded-md px-4 py-2 text-sm font-medium focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 disabled:opacity-50 ${confirmClasses}`}
            >
              {busy ? "Working…" : confirmLabel}
            </button>
          )}
        </div>
      </div>
    </div>
  )
}

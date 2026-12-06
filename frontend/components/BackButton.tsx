"use client"

import { useRouter } from "next/navigation"

type BackButtonProps = {
  /** Explicit label; defaults to "Back". */
  label?: string
  /**
   * Fallback route used when there is no in-app history to go back to (e.g. the
   * page was opened directly). Defaults to the dashboard.
   */
  fallbackHref?: string
  className?: string
  disabled?: boolean
}

/**
 * Standard back control for detail/nested pages. Uses browser history when the
 * user arrived from within the app, otherwise navigates to ``fallbackHref`` so a
 * deep link still lands somewhere sensible.
 */
export default function BackButton({
  label = "Back",
  fallbackHref = "/",
  className = "",
  disabled = false,
}: BackButtonProps) {
  const router = useRouter()

  const handleBack = () => {
    if (typeof window !== "undefined" && window.history.length > 1) {
      const referrer = document.referrer
      // Only use history when the user came from this app; otherwise a deep
      // link / new tab would send them out of the platform.
      if (!referrer || referrer.startsWith(window.location.origin)) {
        router.back()
        return
      }
    }
    router.push(fallbackHref)
  }

  return (
    <button
      type="button"
      onClick={handleBack}
      disabled={disabled}
      className={`inline-flex items-center gap-2 rounded-md border border-gray-300 bg-white px-3 py-1.5 text-sm font-medium text-gray-700 shadow-sm transition-colors hover:bg-gray-50 hover:text-gray-900 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gray-400 disabled:cursor-not-allowed disabled:opacity-50 ${className}`}
      aria-label={label}
    >
      <svg
        aria-hidden="true"
        viewBox="0 0 20 20"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
        className="h-4 w-4"
      >
        <path d="M12.5 15l-5-5 5-5" />
      </svg>
      <span>{label}</span>
    </button>
  )
}
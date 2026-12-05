"use client"

import { useEffect, useState } from "react"
import { useRouter } from "next/navigation"
import { api, getAccessToken } from "@/app/api"

type Me = { id: string; email: string; role: string } | null

export default function Topbar() {
  const router = useRouter()
  const [me, setMe] = useState<Me>(null)

  useEffect(() => {
    let cancelled = false
    // Only relevant when authenticated; when auth is disabled the token is
    // absent and /auth/me is not called (open-access deployments skip this).
    if (!getAccessToken()) {
      setMe(null)
      return
    }
    api.auth
      .me()
      .then((m) => { if (!cancelled) setMe({ id: m.id, email: m.email, role: m.role }) })
      .catch(() => { if (!cancelled) setMe(null) })
    return () => { cancelled = true }
  }, [])

  const logout = () => {
    api.auth.logout()
    setMe(null)
    router.push("/login")
    router.refresh()
  }

  return (
    <header className="flex h-16 items-center justify-between border-b border-gray-200 bg-white px-6">
      <h1 className="text-base font-semibold text-gray-900">
        Vulnerability Assessment Platform
      </h1>
      <div className="flex items-center gap-3 text-sm text-gray-600">
        {me ? (
          <>
            <span className="rounded bg-gray-100 px-2 py-0.5 text-xs font-medium text-gray-700">
              {me.role}
            </span>
            <span className="hidden sm:inline text-gray-700">{me.email}</span>
            <button
              onClick={logout}
              className="rounded border border-gray-300 px-2 py-1 text-xs font-medium text-gray-700 hover:bg-gray-100"
            >
              Sign out
            </button>
          </>
        ) : (
          <span className="text-gray-500">Self-Hosted VAP</span>
        )}
      </div>
    </header>
  )
}
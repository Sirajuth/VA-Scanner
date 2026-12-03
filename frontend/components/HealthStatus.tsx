"use client"

import { useEffect, useState } from "react"
import { api } from "@/app/api"

type Status = "checking" | "ok" | "error"

function StatusRow({ label, state }: { label: string; state: Status }) {
  const color =
    state === "ok"
      ? "bg-green-500"
      : state === "error"
        ? "bg-red-500"
        : "bg-yellow-500"
  const text =
    state === "ok" ? "Connected" : state === "error" ? "Unavailable" : "Checking…"
  return (
    <div className="flex items-center justify-between border-b border-gray-100 py-2 last:border-0">
      <span className="text-sm font-medium text-gray-700">{label}</span>
      <span className="flex items-center gap-2 text-sm text-gray-600">
        <span className={`h-2 w-2 rounded-full ${color}`} />
        {text}
      </span>
    </div>
  )
}

export default function HealthStatus() {
  const [backend, setBackend] = useState<Status>("checking")
  const [db, setDb] = useState<Status>("checking")
  const [redis, setRedis] = useState<Status>("checking")

  const load = async () => {
    setBackend("checking")
    setDb("checking")
    setRedis("checking")
    try {
      await api.health()
      setBackend("ok")
    } catch {
      setBackend("error")
    }
    try {
      await api.dbHealth()
      setDb("ok")
    } catch {
      setDb("error")
    }
    try {
      await api.redisHealth()
      setRedis("ok")
    } catch {
      setRedis("error")
    }
  }

  useEffect(() => {
    load()
    const interval = setInterval(load, 15000)
    return () => clearInterval(interval)
  }, [])

  return (
    <div className="rounded-lg border border-gray-200 bg-white p-5">
      <h2 className="mb-3 text-sm font-semibold uppercase tracking-wide text-gray-500">
        System Health
      </h2>
      <StatusRow label="Backend API" state={backend} />
      <StatusRow label="PostgreSQL" state={db} />
      <StatusRow label="Redis" state={redis} />
    </div>
  )
}
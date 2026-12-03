"use client"

import DashboardShell from "@/components/DashboardShell"

export default function SettingsPage() {
  return (
    <DashboardShell
      title="Settings"
      description="Platform configuration, resource limits, and preferences."
    >
      <div className="rounded-lg border border-gray-200 bg-white p-5">
        <p className="text-sm text-gray-600">
          Settings will be implemented in Phase 10.
        </p>
      </div>
    </DashboardShell>
  )
}
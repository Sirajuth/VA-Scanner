"use client"

import DashboardShell from "@/components/DashboardShell"

export default function IntegrationsPage() {
  return (
    <DashboardShell
      title="Integrations"
      description="Configure and test scanner and AI provider integrations."
    >
      <div className="rounded-lg border border-gray-200 bg-white p-5">
        <p className="text-sm text-gray-600">
          Integrations will be implemented across Phases 4-8.
        </p>
      </div>
    </DashboardShell>
  )
}
"use client"

import DashboardShell from "@/components/DashboardShell"

export default function ReportsPage() {
  return (
    <DashboardShell
      title="Reports"
      description="Exportable assessment reports (PDF, HTML, JSON, CSV)."
    >
      <div className="rounded-lg border border-gray-200 bg-white p-5">
        <p className="text-sm text-gray-600">
          Reporting will be implemented in Phase 9.
        </p>
      </div>
    </DashboardShell>
  )
}
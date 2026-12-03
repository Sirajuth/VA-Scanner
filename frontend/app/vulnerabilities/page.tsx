"use client"

import DashboardShell from "@/components/DashboardShell"

export default function VulnerabilitiesPage() {
  return (
    <DashboardShell
      title="Vulnerabilities"
      description="Browse normalized findings with severity, asset, scanner, CVE/CWE, and verification filters."
    >
      <div className="rounded-lg border border-gray-200 bg-white p-5">
        <p className="text-sm text-gray-600">
          Vulnerability listing will be implemented in Phases 4-7.
        </p>
      </div>
    </DashboardShell>
  )
}
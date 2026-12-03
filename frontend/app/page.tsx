"use client"

import Sidebar from "@/components/Sidebar"
import Topbar from "@/components/Topbar"
import HealthStatus from "@/components/HealthStatus"

const summaryCards = [
  { label: "Total Assets", value: "—" },
  { label: "Total Campaigns", value: "—" },
  { label: "Active Scans", value: "—" },
  { label: "Queued Targets", value: "—" },
]

export default function DashboardPage() {
  return (
    <div className="flex min-h-screen">
      <Sidebar />
      <div className="flex flex-1 flex-col">
        <Topbar />
        <main className="flex-1 p-6">
          <div className="mb-6">
            <h2 className="text-2xl font-semibold text-gray-900">Dashboard</h2>
            <p className="mt-1 text-sm text-gray-600">
              Foundation overview — metrics will populate in later phases.
            </p>
          </div>
          <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {summaryCards.map((card) => (
              <div
                key={card.label}
                className="rounded-lg border border-gray-200 bg-white p-5"
              >
                <div className="text-sm font-medium text-gray-500">{card.label}</div>
                <div className="mt-2 text-3xl font-semibold text-gray-900">
                  {card.value}
                </div>
              </div>
            ))}
          </div>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <HealthStatus />
            <div className="rounded-lg border border-gray-200 bg-white p-5">
              <h2 className="mb-3 text-sm font-semibold uppercase tracking-wide text-gray-500">
                Platform Status
              </h2>
              <p className="text-sm text-gray-600">
                Phase 1 foundation is active. Campaign, scanning, vulnerability
                intelligence, AI, and reporting modules will be enabled in
                subsequent phases.
              </p>
              <ul className="mt-4 space-y-2 text-sm text-gray-600">
                <li>• Authorized security assessments only</li>
                <li>• Initial capacity: 10+ targets, 2 active concurrently</li>
                <li>• Nmap and Nuclei workers: concurrency 1</li>
                <li>• ZAP, Greenbone, local AI: disabled by default</li>
              </ul>
            </div>
          </div>
        </main>
      </div>
    </div>
  )
}
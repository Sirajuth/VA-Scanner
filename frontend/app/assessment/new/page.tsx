"use client"

import { Suspense } from "react"
import DashboardShell from "@/components/DashboardShell"
import AssessmentForm from "@/components/AssessmentForm"

export default function NewAssessmentPage() {
  return (
    <DashboardShell
      title="New Assessment"
      description="Start a single authorized assessment. The applicable scanners (Nmap, Nuclei, ZAP) are selected automatically from the target type and aggregated into one assessment."
    >
      <div className="max-w-3xl">
        <Suspense fallback={<div className="p-5 text-sm text-gray-500">Loading…</div>}>
          <AssessmentForm />
        </Suspense>
      </div>
    </DashboardShell>
  )
}
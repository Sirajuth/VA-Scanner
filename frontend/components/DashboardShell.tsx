import Sidebar from "@/components/Sidebar"
import Topbar from "@/components/Topbar"

export default function DashboardShell({
  title,
  description,
  children,
}: {
  title: string
  description: string
  children?: React.ReactNode
}) {
  return (
    <div className="flex min-h-screen">
      <Sidebar />
      <div className="flex flex-1 flex-col">
        <Topbar />
        <main className="flex-1 p-6">
          <h2 className="text-2xl font-semibold text-gray-900">{title}</h2>
          <p className="mt-1 text-sm text-gray-600">{description}</p>
          <div className="mt-6">{children}</div>
        </main>
      </div>
    </div>
  )
}
import Link from "next/link"

type NavItem = {
  href: string
  label: string
}

const navItems: NavItem[] = [
  { href: "/", label: "Dashboard" },
  { href: "/campaigns", label: "Assessment Campaigns" },
  { href: "/scans", label: "Nmap Scans" },
  { href: "/nuclei", label: "Nuclei Scans" },
  { href: "/zap", label: "ZAP Scans" },
  { href: "/queue", label: "Scan Queue" },
  { href: "/vulnerabilities", label: "Vulnerabilities" },
  { href: "/assets", label: "Assets" },
  { href: "/knowledge-base", label: "Knowledge Base" },
  { href: "/knowledge-base/correlation", label: "Finding Correlation" },
  { href: "/reports", label: "Reports" },
  { href: "/integrations", label: "Integrations" },
  { href: "/settings", label: "Settings" },
]

export default function Sidebar() {
  return (
    <aside className="w-64 shrink-0 border-r border-gray-200 bg-white">
      <div className="flex h-16 items-center border-b border-gray-200 px-6">
        <span className="text-lg font-semibold text-gray-900">VA Scanner</span>
      </div>
      <nav className="flex flex-col gap-1 p-3">
        {navItems.map((item) => (
          <Link
            key={item.href}
            href={item.href}
            className="rounded-md px-3 py-2 text-sm font-medium text-gray-700 hover:bg-gray-100 hover:text-gray-900"
          >
            {item.label}
          </Link>
        ))}
      </nav>
    </aside>
  )
}
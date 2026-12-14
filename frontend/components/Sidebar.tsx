import Link from "next/link"
import { usePathname } from "next/navigation"

type NavItem = {
  href: string
  label: string
}

const navItems: NavItem[] = [
  { href: "/", label: "Dashboard" },
  { href: "/campaigns", label: "Assessment Campaigns" },
  { href: "/individual", label: "Individual Scans" },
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
  const pathname = usePathname()

  // A route is active when it matches the current path exactly, or when the
  // current path is nested under it. Crucially, an EXACT match anywhere wins
  // over a prefix match: `/knowledge-base/correlation` must highlight only
  // "Finding Correlation", never "Knowledge Base" as well.
  const isActive = (href: string) => {
    if (href === "/") return pathname === "/"
    if (pathname === href) return true
    const isPrefix = pathname.startsWith(href + "/")
    if (!isPrefix) return false
    // Prefix match only applies if no other nav item matches the path exactly.
    const exactElsewhere = navItems.some((item) => item.href === pathname)
    return !exactElsewhere
  }

  return (
    // Fixed/sticky sidebar: it stays put while the main content scrolls, and
    // scrolls internally if the navigation is taller than the viewport.
    <aside className="h-full w-64 shrink-0 overflow-y-auto border-r border-gray-200 bg-white">
      <div className="flex h-16 items-center border-b border-gray-200 px-6">
        <span className="text-lg font-semibold text-gray-900">VA Scanner</span>
      </div>
      <nav className="flex flex-col gap-1 p-3">
        {navItems.map((item) => (
          <Link
            key={item.href}
            href={item.href}
            aria-current={isActive(item.href) ? "page" : undefined}
            className={`rounded-md px-3 py-2 text-sm font-medium ${
              isActive(item.href)
                ? "bg-gray-100 text-gray-900"
                : "text-gray-700 hover:bg-gray-100 hover:text-gray-900"
            }`}
          >
            {item.label}
          </Link>
        ))}
      </nav>
    </aside>
  )
}
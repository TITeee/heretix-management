import type { ReactNode } from "react"
import Link from "next/link"
import { FaTriangleExclamation } from "react-icons/fa6"
import { SEVERITY_COLORS, getAlertSeverityTier, type SeverityTier } from "@/lib/severity"

export type AlertSummary = Record<string, number>

const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]

const SUMMARY_KEY: Record<SeverityTier, string> = {
  critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", na: "UNKNOWN",
}

// Counts per tier, decided by getAlertSeverityTier like every other severity
// count in the app. Takes rows grouped by both severity and cvssScore (the
// score is the tier's fallback); anything not in a known tier is UNKNOWN, so
// the total always matches the real alert count.
export function buildAlertSummary(rows: { severity: string | null; cvssScore?: number | null; _count: { id: number } }[]): AlertSummary {
  const summary: AlertSummary = {}
  for (const r of rows) {
    const key = SUMMARY_KEY[getAlertSeverityTier(r.severity, r.cvssScore ?? null)]
    summary[key] = (summary[key] ?? 0) + r._count.id
  }
  return summary
}

function severityColor(s: string): string {
  return SEVERITY_COLORS[getAlertSeverityTier(s, null)]
}

// Only linked when scoped to a single asset — a tag's summary spans many
// assets (or many packages), and /alerts has no filter that means "any of
// these," so linking there would either be wrong or need a filter that
// doesn't exist yet.
export function AlertSummaryBadges({ summary, kevCount, assetId, filter = "" }: {
  summary: AlertSummary
  kevCount?: number
  assetId?: string
  /** More of the Alerts list's URL parameters for the links, for counts of a narrower set ("&distroData=distro"). */
  filter?: string
}) {
  function wrap(key: string, href: string, badge: ReactNode) {
    if (!assetId) return <span key={key}>{badge}</span>
    return (
      <Link key={key} href={href} className="hover:opacity-80">
        {badge}
      </Link>
    )
  }

  return (
    <div className="flex items-center gap-2 flex-wrap">
      {SEVERITY_ORDER.map(s => wrap(
        s,
        `/alerts?assetId=${assetId}&severity=${s}${filter}`,
        <span
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs font-semibold"
          style={{ backgroundColor: severityColor(s), color: s === "UNKNOWN" ? "#374151" : "#fff" }}
        >
          {s}: {summary[s] ?? 0}
        </span>
      ))}
      {kevCount !== undefined && wrap(
        "KEV",
        `/alerts?assetId=${assetId}&kev=1${filter}`,
        <span
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs font-semibold text-white"
          style={{ backgroundColor: SEVERITY_COLORS.critical }}
        >
          <FaTriangleExclamation className="h-3 w-3" />
          KEV: {kevCount}
        </span>
      )}
    </div>
  )
}

import Link from "next/link"
import { ExternalLink } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { SEVERITY_COLORS, type SeverityCounts } from "@/lib/severity"

const TIERS = [
  { key: "critical", param: "CRITICAL", text: "text-white" },
  { key: "high", param: "HIGH", text: "text-white" },
  { key: "medium", param: "MEDIUM", text: "text-white" },
  { key: "low", param: "LOW", text: "text-white" },
  { key: "na", param: "UNKNOWN", text: "text-neutral-900" },
] as const

/**
 * The open alerts of one package on one asset: a badge per severity tier, each linking to
 * those alerts, and a link to all of them. An outline "0" when there are none.
 */
export function PackageAlertBadges({ assetId, name, version, counts }: { assetId: string; name: string; version: string; counts: SeverityCounts }) {
  const total = TIERS.reduce((sum, { key }) => sum + counts[key], 0)
  if (total === 0) return <Badge variant="outline" className="rounded-md">0</Badge>
  const href = `/alerts?assetId=${assetId}&packageName=${encodeURIComponent(name)}&packageVersion=${encodeURIComponent(version)}`
  return (
    <div className="flex items-center gap-1.5 flex-nowrap whitespace-nowrap">
      {TIERS.filter(({ key }) => counts[key] > 0).map(({ key, param, text }) => (
        <Link key={key} href={`${href}&severity=${param}`}>
          <Badge style={{ backgroundColor: SEVERITY_COLORS[key] }} className={`${text} cursor-pointer rounded-md`}>{counts[key]}</Badge>
        </Link>
      ))}
      <Link href={href} title={`All ${total} alerts for this package`}>
        <ExternalLink className="h-4 w-4 text-foreground" />
      </Link>
    </div>
  )
}

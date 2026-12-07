import { Badge } from "@/components/ui/badge"
import { cn } from "@/lib/utils"
import { distroName, type FixSource, type FixSourceCounts } from "@/lib/fix-source"

const STYLE: Record<FixSource, string> = {
  distro: "border-green-300 text-green-800 dark:border-green-800 dark:text-green-300",
  red_hat: "border-amber-300 text-amber-800 dark:border-amber-700 dark:text-amber-300",
}

/** What each label means, for its tooltip. */
export function fixSourceHint(source: FixSource, distro: string): string {
  return source === "distro"
    ? `${distro} published an advisory for this fix, so dnf updateinfo lists it.`
    : `Only Red Hat's advisory names this fix. ${distro} may not have released it yet, or may have released the package before its advisory, so dnf updateinfo may not list it.`
}

export function fixSourceLabel(source: FixSource, distro: string): string {
  return source === "distro" ? distro : "Red Hat only"
}

/** One alert's fix source: the distro's name or "Red Hat only". */
export function FixSourceBadge({ source, ecosystem, count, className }: {
  source: FixSource
  ecosystem: string
  /** Shown after the label when given (a package's count of such fixes). */
  count?: number
  className?: string
}) {
  const distro = distroName(ecosystem) ?? "The distribution"
  return (
    <Badge variant="outline" className={cn("text-[10px] font-normal px-1.5 py-0", STYLE[source], className)} title={fixSourceHint(source, distro)}>
      {fixSourceLabel(source, distro)}{count !== undefined && <span className="ml-1 tabular-nums">{count}</span>}
    </Badge>
  )
}

/** A package's fixes by source, for the Packages tab's Fix source column. Nothing when it has none. */
export function FixSourceCountsCell({ counts, ecosystem }: { counts: FixSourceCounts | undefined; ecosystem: string }) {
  if (!counts || (counts.distro === 0 && counts.redHat === 0)) return null
  return (
    <div className="flex flex-wrap gap-1">
      {counts.distro > 0 && <FixSourceBadge source="distro" ecosystem={ecosystem} count={counts.distro} />}
      {counts.redHat > 0 && <FixSourceBadge source="red_hat" ecosystem={ecosystem} count={counts.redHat} />}
    </div>
  )
}

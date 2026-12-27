/**
 * How the Alerts list narrows and groups alerts in the browser. Moved out of
 * app/(console)/alerts/alerts-table.tsx unchanged, so the server-side list
 * (lib/alerts/query.ts) can be checked against the very code the page runs
 * (lib/alerts/query.integration.test.ts). Client-safe: no database access.
 */
import { getAlertSeverityTier } from "@/lib/severity"
import { alertSlaStatus } from "@/lib/sla"
import { distroPriorityLabel } from "@/lib/distro-priority"
import { distroDataOf } from "@/lib/fix-source"

export type Alert = {
  id: string
  assetId: string
  packageName: string
  packageVersion: string
  ecosystem: string
  externalId: string
  sources: string[]
  cvssScore: number | null
  cvssVector: string | null
  severity: string | null
  summary: string | null
  isKev: boolean
  epssScore: number | null
  epssPercentile: number | null
  approximateMatch: boolean
  status: string
  notes: string | null
  resolveReason: string | null
  vexJustification?: string | null
  ignoreReason?: string | null
  fixedVersion?: string | null
  /** The AlmaLinux / Rocky Linux advisory that matched (lib/fix-source.ts). */
  distroAdvisory?: string | null
  packageDirect?: boolean | null
  packageExists?: boolean
  /** The package's runtime facts from the last SBOM (Package.inUse, usedBy, needsRestart); null or absent when not determined. */
  packageInUse?: boolean | null
  packageUsedBy?: string[]
  packageNeedsRestart?: boolean
  /** The services that still run an old file of the package (heretix-cli 0.7.1 and later). */
  packageRestartNeededBy?: string[]
  sourcePackage?: string | null
  distroPriority?: string | null
  fixStatus?: string | null
  fixStatusDetail?: string | null
  /** The part of the product the CVE is in (Windows Server: "Role: DNS Server"). */
  component?: string | null
  /** Set aside by a scan because the server does not run the role the CVE is in. */
  notApplicableByScan?: boolean
  detectedAt: Date
  dueDate: Date | null
  /** The BOD 26-04 timeline (lib/bod-26-04.ts), while the SLA settings are on that mode. */
  bodTimeline?: string | null
  updatedAt: Date
  resolvedAt: Date | null
  asset: { id: string; name: string; hostname: string }
  tags: { id: string; name: string; color: string | null; isDefault?: boolean }[]
  // Display-only: set on the representative row of a source-package group
  // (e.g. binutils's eight binary packages sharing one CVE) so the table can
  // show one row instead of one per sibling. Never persisted — computed in
  // the browser from sourcePackage, and every member stays a real, separately
  // addressable Alert underneath (selection, export, and the detail sheet all
  // still operate on the full list).
  _groupMembers?: Alert[]
}

// Filter value for alerts with no distro rating / fix status; not a label
// either can ever have.
export const NONE_OPTION = "\u0000none"

/** The faceted filters of the Alerts list; an empty set does not narrow. */
export type ListFilters = {
  asset: Set<string>
  status: Set<string>
  cvss: Set<string>
  kev: Set<string>
  ecosystem: Set<string>
  sources: Set<string>
  tag: Set<string>
  dependency: Set<string>
  inventory: Set<string>
  due: Set<string>
  distro: Set<string>
  fixStatus: Set<string>
  /** "available" or "none": whether the alert has a fixed version. */
  fix: Set<string>
  /** "yes", "no" or "unknown": whether a running process had the package loaded (Package.inUse). */
  inUse: Set<string>
  /** AlmaLinux / Rocky Linux: "distro" or "red_hat" (lib/fix-source.ts distroDataOf); any other alert does not match. */
  distroData?: Set<string>
}

/** The In use filter value of an alert: its package's inUse, "unknown" when null or the package is gone. */
export function inUseValue(alert: Pick<Alert, "packageInUse">): string {
  return alert.packageInUse === true ? "yes" : alert.packageInUse === false ? "no" : "unknown"
}

export function matchesListFilters(alert: Alert, f: ListFilters, now: Date = new Date()): boolean {
  if (f.asset.size > 0 && !f.asset.has(alert.assetId)) return false
  if (f.status.size > 0 && !f.status.has(alert.status)) return false
  if (f.cvss.size > 0) {
    const tier = getAlertSeverityTier(alert.severity, alert.cvssScore)
    if (!f.cvss.has(tier)) return false
  }
  if (f.kev.size > 0) {
    const matches =
      (f.kev.has("kev") && alert.isKev) ||
      (f.kev.has("malware") && alert.externalId.startsWith("MAL-"))
    if (!matches) return false
  }
  if (f.ecosystem.size > 0 && !f.ecosystem.has(alert.ecosystem)) return false
  if (f.sources.size > 0 && !alert.sources.some(s => f.sources.has(s))) return false
  if (f.tag.size > 0 && !alert.tags.some(t => f.tag.has(t.id))) return false
  if (f.dependency.size > 0) {
    if (f.dependency.has("direct") && alert.packageDirect !== true) return false
    if (f.dependency.has("indirect") && alert.packageDirect !== false) return false
  }
  if (f.inventory.size > 0 && !f.inventory.has(alert.packageExists === false ? "missing" : "present")) return false
  if (f.due.size > 0) {
    const status = alertSlaStatus(alert, now)
    if (!f.due.has(status)) return false
  }
  if (f.distro.size > 0) {
    const label = distroPriorityLabel(alert.ecosystem, alert.distroPriority) ?? NONE_OPTION
    if (!f.distro.has(label)) return false
  }
  if (f.fixStatus.size > 0 && !f.fixStatus.has(alert.fixStatus || NONE_OPTION)) return false
  if (f.fix.size > 0 && !f.fix.has(alert.fixedVersion ? "available" : "none")) return false
  if (f.inUse.size > 0 && !f.inUse.has(inUseValue(alert))) return false
  if (f.distroData && f.distroData.size > 0) {
    const d = distroDataOf({ ecosystem: alert.ecosystem, distroAdvisory: alert.distroAdvisory ?? null })
    if (!d || !f.distroData.has(d)) return false
  }
  return true
}

// Collapses sibling findings from the same upstream source package (e.g.
// binutils splits into eight binary packages on Debian, each reporting the
// same CVE) into one row. Nothing is hidden: the representative row lists
// every member, and selection/export/the detail sheet all still act on the
// real underlying alerts, never the group itself.
export function groupBySourcePackage(alerts: Alert[]): Alert[] {
  const groups = new Map<string, Alert[]>()
  for (const alert of alerts) {
    const key = `${alert.assetId}::${alert.sourcePackage ?? alert.packageName}::${alert.packageVersion}::${alert.externalId}`
    const group = groups.get(key)
    if (group) group.push(alert)
    else groups.set(key, [alert])
  }
  return [...groups.values()].map(members => {
    if (members.length === 1) return members[0]
    const [first, ...rest] = [...members].sort((a, b) => a.packageName.localeCompare(b.packageName))
    return { ...first, _groupMembers: [first, ...rest] }
  })
}

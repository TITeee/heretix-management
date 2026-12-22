/**
 * The asset page's source view: its alerts counted as findings, the unit the Alerts list shows
 * a row for (Alert.findingKey: one asset, source package, version and vulnerability), so a
 * count here is the number of rows the link beside it opens. A library split into a dozen
 * binary packages that all report one CVE is one finding, not twelve alerts.
 */
import { emptySeverityCounts, getAlertSeverityTier, type SeverityCounts, type SeverityTier } from "@/lib/severity"

export type FindingAlert = {
  findingKey: string | null
  packageName: string
  sourcePackage: string | null
  severity: string | null
  cvssScore: number | null
  isKev: boolean
}

export type Finding = { source: string; tier: SeverityTier; kev: boolean }

const TIER_ORDER: SeverityTier[] = ["critical", "high", "medium", "low", "na"]

/** The source package of an alert, or the package itself when it has none (as findingKey reads it). */
export function sourceOfAlert(a: Pick<FindingAlert, "packageName" | "sourcePackage">): string {
  return a.sourcePackage ?? a.packageName
}

/**
 * The alerts grouped into findings. The members of a finding share a vulnerability, so they
 * share a severity; if they differ anyway the most severe decides, and one KEV member makes it KEV.
 */
export function groupFindings(alerts: FindingAlert[]): Finding[] {
  const byKey = new Map<string, Finding>()
  alerts.forEach((a, i) => {
    // An alert with no key stands alone.
    const key = a.findingKey ?? `alone:${i}`
    const tier = getAlertSeverityTier(a.severity, a.cvssScore)
    const found = byKey.get(key)
    if (!found) {
      byKey.set(key, { source: sourceOfAlert(a), tier, kev: a.isKev })
      return
    }
    if (TIER_ORDER.indexOf(tier) < TIER_ORDER.indexOf(found.tier)) found.tier = tier
    if (a.isKev) found.kev = true
  })
  return [...byKey.values()]
}

/** Findings per severity tier, for each source package. */
export function findingsBySource(alerts: FindingAlert[]): Record<string, SeverityCounts> {
  const bySource: Record<string, SeverityCounts> = {}
  for (const f of groupFindings(alerts)) {
    const counts = (bySource[f.source] ??= emptySeverityCounts())
    counts[f.tier]++
  }
  return bySource
}

const SUMMARY_KEY: Record<SeverityTier, string> = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", na: "UNKNOWN" }

/** The Open Alert Summary's numbers (AlertSummary keys) counted per binary package: every alert. */
export function alertSummary(alerts: FindingAlert[]): { summary: Record<string, number>; kevCount: number; total: number } {
  const summary: Record<string, number> = {}
  for (const a of alerts) {
    const key = SUMMARY_KEY[getAlertSeverityTier(a.severity, a.cvssScore)]
    summary[key] = (summary[key] ?? 0) + 1
  }
  return { summary, kevCount: alerts.filter((a) => a.isKev).length, total: alerts.length }
}

/** The Open Alert Summary's numbers (AlertSummary keys) counted as findings. */
export function findingSummary(alerts: FindingAlert[]): { summary: Record<string, number>; kevCount: number; total: number } {
  const summary: Record<string, number> = {}
  let kevCount = 0
  const findings = groupFindings(alerts)
  for (const f of findings) {
    summary[SUMMARY_KEY[f.tier]] = (summary[SUMMARY_KEY[f.tier]] ?? 0) + 1
    if (f.kev) kevCount++
  }
  return { summary, kevCount, total: findings.length }
}

export type SourceRow = {
  /** The source package (the package itself when it has none). */
  name: string
  /** The binary packages of the asset built from it, sorted. */
  binaries: string[]
  severities: SeverityCounts
  count: number
}

/**
 * One row per source package of the asset's inventory: its binary packages and its findings.
 * `sourceOf` is the table's own reading of a package's source (null for a language package, which is its own).
 */
export function buildSourceRows<P extends { name: string }>(
  packages: P[],
  sourceOf: (p: P) => string | null,
  findings: Record<string, SeverityCounts>,
): SourceRow[] {
  const binaries = new Map<string, Set<string>>()
  for (const p of packages) {
    const source = sourceOf(p) ?? p.name
    if (!binaries.has(source)) binaries.set(source, new Set())
    binaries.get(source)!.add(p.name)
  }
  // A source with findings but no package left in the inventory still shows.
  for (const source of Object.keys(findings)) if (!binaries.has(source)) binaries.set(source, new Set())
  return [...binaries.entries()].map(([name, set]) => {
    const severities = findings[name] ?? emptySeverityCounts()
    return {
      name,
      binaries: [...set].sort((a, b) => a.localeCompare(b)),
      severities,
      count: severities.critical + severities.high + severities.medium + severities.low + severities.na,
    }
  })
}

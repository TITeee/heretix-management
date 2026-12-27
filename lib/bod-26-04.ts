/**
 * CISA's Binding Operational Directive 26-04, "Prioritizing Security Updates Based on Risk"
 * (June 2026): how long a vulnerability may stay unfixed, from four facts. The table is CISA's
 * Table 1 as it stands; nothing here weighs the facts in a way of its own. Client-safe.
 *
 * https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk
 */

export type BodTimeline = "3d_forensic" | "3d" | "14d" | "60d" | "next_upgrade"

export const BOD_TIMELINES: Record<BodTimeline, { label: string; days: number | null }> = {
  "3d_forensic": { label: "3 days and forensic triage", days: 3 },
  "3d": { label: "3 days", days: 3 },
  "14d": { label: "14 days", days: 14 },
  "60d": { label: "60 days", days: 60 },
  "next_upgrade": { label: "Next upgrade", days: null },
}

export function isBodTimeline(value: unknown): value is BodTimeline {
  return typeof value === "string" && Object.hasOwn(BOD_TIMELINES, value)
}

export type BodFacts = {
  /** The asset is publicly exposed: it carries the default tag "Internet Facing". */
  exposed: boolean
  kev: boolean
  /** SSVC Automatable is "yes". */
  automatable: boolean
  /** SSVC Technical Impact is "total". */
  total: boolean
}

/** Table 1, one row per combination: exposed, in KEV, automatable, total technical impact. */
export const BOD_TABLE: readonly (BodFacts & { timeline: BodTimeline })[] = ([
  [true, true, true, true, "3d_forensic"],
  [true, true, true, false, "3d"],
  [true, true, false, true, "3d_forensic"],
  [true, true, false, false, "14d"],
  [true, false, true, true, "3d"],
  [true, false, true, false, "14d"],
  [true, false, false, true, "14d"],
  [true, false, false, false, "60d"],
  [false, true, true, true, "3d_forensic"],
  [false, true, true, false, "14d"],
  [false, true, false, true, "14d"],
  [false, true, false, false, "14d"],
  [false, false, true, true, "60d"],
  [false, false, true, false, "60d"],
  [false, false, false, true, "next_upgrade"],
  [false, false, false, false, "next_upgrade"],
] as const).map(([exposed, kev, automatable, total, timeline]) => ({ exposed, kev, automatable, total, timeline }))

/**
 * What the directive takes for a CVE that CISA has not assessed: not automatable, total impact.
 * Also used for a finding that has no CVE.
 */
export const BOD_ASSUMED = { ssvcAutomatable: "no", ssvcTechnicalImpact: "total" } as const

/** CISA's facts about a CVE as an alert keeps them. */
export type CisaFacts = {
  kevDateAdded: Date | null
  ssvcAutomatable: string | null
  ssvcTechnicalImpact: string | null
}

/**
 * Whether the days of an alert count from its KEV date rather than its detection. The date is a
 * day, which counts from its end (setBodDates in lib/sla-dates.ts).
 */
export function countsFromKev(alert: { isKev: boolean; kevDateAdded: Date | string | null; detectedAt: Date | string }): boolean {
  if (!alert.isKev || !alert.kevDateAdded) return false
  return new Date(alert.kevDateAdded).getTime() + 24 * 60 * 60 * 1000 - 1000 < new Date(alert.detectedAt).getTime()
}

/** CISA's facts from a heretix-api result; null when it is one that does not carry them (heretix-api 0.15 and earlier). */
export function cisaFactsOf(v: {
  kevDateAdded?: string | null
  ssvcAutomatable?: string | null
  ssvcTechnicalImpact?: string | null
}): CisaFacts | null {
  if (v.ssvcAutomatable === undefined && v.kevDateAdded === undefined) return null
  return {
    kevDateAdded: v.kevDateAdded ? new Date(v.kevDateAdded) : null,
    ssvcAutomatable: v.ssvcAutomatable ?? null,
    ssvcTechnicalImpact: v.ssvcTechnicalImpact ?? null,
  }
}

export function sameCisaFacts(a: CisaFacts, b: CisaFacts): boolean {
  return (a.kevDateAdded?.getTime() ?? null) === (b.kevDateAdded?.getTime() ?? null)
    && a.ssvcAutomatable === b.ssvcAutomatable
    && a.ssvcTechnicalImpact === b.ssvcTechnicalImpact
}

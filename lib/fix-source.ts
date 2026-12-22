/**
 * Whose advisory a fix on an AlmaLinux or Rocky Linux alert rests on.
 *
 * heretix-api matches these distros against two kinds of data: their own advisories
 * (ALSA, RLSA, read from OSV), which name fixed packages only, and Red Hat's own data,
 * borrowed for everything else (lib/fix-status.ts). A fixed version can come from
 * either. When the distro's own advisory matched, the fix is in its repositories and
 * `dnf updateinfo` lists it. When only Red Hat's did, the distro may not have released
 * the build yet, or may have released it before publishing the advisory: AlmaLinux
 * shipped firefox 153.8.0 to AppStream with no ALSA, so `dnf updateinfo --security`
 * did not show it while the alert did.
 *
 * The advisory that matched is one of the finding's aliases (heretix-api adds the id
 * of every source row that matched). A CVE's own master carries no OSV id, so an
 * advisory id among the aliases is one that matched this package.
 */

import { alertSummary, findingSummary, type FindingAlert } from "@/lib/source-view"

export type FixSource = "distro" | "red_hat"

type Distro = { name: string; prefix: string }

const DISTROS: Record<string, Distro> = {
  "AlmaLinux:": { name: "AlmaLinux", prefix: "AL" },
  "Rocky Linux:": { name: "Rocky Linux", prefix: "RL" },
}

function distroOf(ecosystem: string): (Distro & { major: string }) | null {
  for (const [p, d] of Object.entries(DISTROS)) {
    if (ecosystem.startsWith(p)) return { ...d, major: ecosystem.slice(p.length).split(".")[0] }
  }
  return null
}

/** "AlmaLinux" or "Rocky Linux" for their ecosystems; null for any other. */
export function distroName(ecosystem: string): string | null {
  return distroOf(ecosystem)?.name ?? null
}

/**
 * The distro's own advisory among a finding's aliases (ALSA-2026:106287; ALBA and ALEA,
 * a bug fix or enhancement that also fixes a CVE, count too). The latest when several
 * match. Null for an ecosystem that borrows nothing.
 */
export function distroAdvisoryOf(ecosystem: string, aliases: string[] | undefined): string | null {
  const d = distroOf(ecosystem)
  if (!d) return null
  const pattern = new RegExp(`^${d.prefix}[SBE]A-(\\d{4}):(\\d+)$`)
  let latest: { id: string; year: number; num: number } | null = null
  for (const a of aliases ?? []) {
    const m = pattern.exec(a)
    if (!m) continue
    const year = Number(m[1]), num = Number(m[2])
    if (!latest || year > latest.year || (year === latest.year && num > latest.num)) latest = { id: a, year, num }
  }
  return latest?.id ?? null
}

/**
 * Whose advisory the alert's fix rests on, for an AlmaLinux or Rocky Linux alert with a
 * fixed version; null otherwise, and when the caller did not load `distroAdvisory`.
 */
export function fixSourceOf(a: { ecosystem: string; fixedVersion?: string | null; distroAdvisory?: string | null }): FixSource | null {
  if (!a.fixedVersion || a.distroAdvisory === undefined || !distroOf(a.ecosystem)) return null
  return a.distroAdvisory ? "distro" : "red_hat"
}

/**
 * Whether an AlmaLinux or Rocky Linux finding rests on the distro's own data or on Red Hat's
 * alone. The distro publishes advisories for what it fixed, so "distro" is a finding its own
 * advisory names (and `dnf updateinfo` lists); "red_hat" is every other one: a fix only Red
 * Hat's advisory names, and every finding with no fix, which Red Hat's VEX alone reports.
 * Null for any other ecosystem, and when the caller did not load `distroAdvisory`.
 */
export type DistroData = "distro" | "red_hat"

export function distroDataOf(a: { ecosystem: string; distroAdvisory?: string | null }): DistroData | null {
  if (a.distroAdvisory === undefined || !distroOf(a.ecosystem)) return null
  return a.distroAdvisory ? "distro" : "red_hat"
}

/** The choices of the "Distro data" filter (Alerts list, an asset's Packages tab). */
export const DISTRO_DATA_OPTIONS: { value: DistroData; label: string }[] = [
  { value: "distro", label: "Distro advisory" },
  { value: "red_hat", label: "Red Hat only" },
]

/**
 * A package's "Distro data" value from its open alerts: "distro" when the distro's own advisory
 * names at least one of its findings, "red_hat" when it has AlmaLinux / Rocky Linux alerts and
 * none does, null when it has none. A package is one or the other, never both.
 */
export function packageDistroData<A extends { ecosystem: string; distroAdvisory: string | null }>(alerts: A[]): DistroData | null {
  let result: DistroData | null = null
  for (const a of alerts) {
    const d = distroDataOf(a)
    if (d === "distro") return "distro"
    if (d === "red_hat") result = "red_hat"
  }
  return result
}

/** The "Distro data" value of a group of packages (a source package's binaries), by the same rule. */
export function mergeDistroData(values: (DistroData | null | undefined)[]): DistroData | null {
  if (values.includes("distro")) return "distro"
  return values.includes("red_hat") ? "red_hat" : null
}

/**
 * The Open Alert Summary of what a choice of the "Distro data" filter takes in: its open alerts by
 * severity tier and on KEV, counted per binary package (every alert) and per source package
 * (findings, the Alerts list's rows). Keyed by the choice, "distro", "red_hat" or both
 * ("distro,red_hat", in DISTRO_DATA_OPTIONS order).
 */
export type DistroDataSummary = { summary: Record<string, number>; kevCount: number; total: number }
export type DistroDataCounts = Record<string, { binary: DistroDataSummary; source: DistroDataSummary }>

export function countDistroData<A extends FindingAlert & { ecosystem: string; distroAdvisory: string | null }>(alerts: A[]): DistroDataCounts {
  const choices = [["distro"], ["red_hat"], ["distro", "red_hat"]] as const
  const counts: DistroDataCounts = {}
  for (const choice of choices) {
    const taken = alerts.filter((a) => {
      const d = distroDataOf(a)
      return !!d && (choice as readonly string[]).includes(d)
    })
    counts[choice.join(",")] = { binary: alertSummary(taken), source: findingSummary(taken) }
  }
  return counts
}

/** The countDistroData() key of a filter selection. */
export function distroDataKey(selected: ReadonlySet<string>): string {
  return DISTRO_DATA_OPTIONS.map((o) => o.value).filter((v) => selected.has(v)).join(",")
}

/** The ecosystem prefixes distroDataOf() applies to, for a query that filters by it. */
export const DISTRO_DATA_ECOSYSTEM_PREFIXES = Object.keys(DISTROS)

/** The advisory's page on the distro's errata site. */
export function distroAdvisoryUrl(ecosystem: string, id: string): string | null {
  const d = distroOf(ecosystem)
  if (!d) return null
  if (d.name === "AlmaLinux") return `https://errata.almalinux.org/${d.major}/${id.replace(":", "-")}.html`
  return `https://errata.rockylinux.org/${id}`
}

export type FixSourceCounts = { distro: number; redHat: number }

/** How many of the alerts' fixes rest on the distro's own advisory and how many on Red Hat's only, per key. */
export function countFixSources<A extends { ecosystem: string; fixedVersion: string | null; distroAdvisory: string | null }>(
  alerts: A[],
  keyOf: (a: A) => string,
): Map<string, FixSourceCounts> {
  const counts = new Map<string, FixSourceCounts>()
  for (const a of alerts) {
    const source = fixSourceOf(a)
    if (!source) continue
    const key = keyOf(a)
    const c = counts.get(key) ?? { distro: 0, redHat: 0 }
    if (source === "distro") c.distro++
    else c.redHat++
    counts.set(key, c)
  }
  return counts
}

/**
 * The same, counted as findings (lib/source-view.ts): the binary packages of one finding are
 * built from one source and fixed by one advisory, so the finding rests on the distro's own
 * advisory when any of them does.
 */
export function countFixSourcesByFinding<A extends { findingKey: string | null; ecosystem: string; fixedVersion: string | null; distroAdvisory: string | null }>(
  alerts: A[],
  keyOf: (a: A) => string,
): Map<string, FixSourceCounts> {
  const byFinding = new Map<string, { key: string; source: FixSource }>()
  alerts.forEach((a, i) => {
    const source = fixSourceOf(a)
    if (!source) return
    const id = a.findingKey ?? `alone:${i}`
    const found = byFinding.get(id)
    if (!found) byFinding.set(id, { key: keyOf(a), source })
    else if (source === "distro") found.source = "distro"
  })
  const counts = new Map<string, FixSourceCounts>()
  for (const { key, source } of byFinding.values()) {
    const c = counts.get(key) ?? { distro: 0, redHat: 0 }
    if (source === "distro") c.distro++
    else c.redHat++
    counts.set(key, c)
  }
  return counts
}

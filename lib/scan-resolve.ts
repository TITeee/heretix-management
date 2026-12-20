/**
 * How a scan treats an open alert that heretix-api no longer reports for a
 * package whose answer was complete.
 *
 * Why it vanished decides what the scan may conclude:
 *  - package_updated: the package moved to another version since the last
 *    scan, so the finding plausibly doesn't apply to the new one. The update
 *    is the evidence; resolve at once.
 *  - package_excluded: the package was reclassified as never scanned (dev-only,
 *    kernel/build, OS-managed). Our own inventory decision; resolve at once.
 *  - kernel_inactive: the package is an installed kernel the host did not boot
 *    (lib/inactive-kernel.ts). Same as package_excluded, but worded as what it is,
 *    since the package is still installed and a reboot into it brings the alerts back.
 *  - unfixed_left_out: heretix-api matched the finding and left it out because of the
 *    Unfixed Findings setting (lib/unfixed-findings.ts) and named it. Our own
 *    decision; resolve at once.
 *  - not_reported: nothing about the package changed, only heretix-api stopped
 *    returning the finding. That is a rejected CVE or a corrected range, but
 *    equally a broken data load that returns empty answers, which would
 *    otherwise close every real finding silently. So it waits out a grace
 *    period and, past it, until heretix-api has read the finding's sources again
 *    since it went missing; and a scan that would close a large share of an
 *    asset's alerts this way closes none of them (the circuit breaker) and says so.
 */

export type AbsenceCause = "package_updated" | "package_excluded" | "kernel_inactive" | "unfixed_left_out" | "not_reported"

/**
 * Marks a resolution the scan made on its own. Alerts closed this way are reopened
 * once the scan reports them again; a human decision carries no prefix and stands.
 */
export const AUTO_RESOLVE_PREFIX = "Auto-resolved: "

// Kept apart so the timeline, and any metric that wants only fixes, can tell
// a package update from a data change in heretix-api.
export const RESOLVE_REASONS: Record<AbsenceCause, string> = {
  package_updated: `${AUTO_RESOLVE_PREFIX}no longer detected after the package was updated`,
  package_excluded: `${AUTO_RESOLVE_PREFIX}package is excluded from scanning`,
  kernel_inactive: `${AUTO_RESOLVE_PREFIX}installed kernel that is not the running one`,
  unfixed_left_out: `${AUTO_RESOLVE_PREFIX}left out by the unfixed findings setting`,
  not_reported: `${AUTO_RESOLVE_PREFIX}no longer reported by heretix-api`,
}

/**
 * The reasons for which a scan resolved an alert that nobody fixed. The dashboard's
 * resolved trend and time to resolve, and the reports' resolved counts, leave these
 * out: what they say is how much was remediated, and a package set aside, a kernel the
 * host did not boot, a finding the setting leaves out, and one heretix-api stopped
 * reporting (a rejected CVE, a corrected range) are not remediation. A package update
 * and a person's decision count. The stored reason decides, so past resolutions are
 * counted the same way.
 */
export const NOT_A_FIX_REASONS: string[] = [
  RESOLVE_REASONS.package_excluded,
  RESOLVE_REASONS.kernel_inactive,
  RESOLVE_REASONS.unfixed_left_out,
  RESOLVE_REASONS.not_reported,
]

/**
 * The batch search's former per-package cap. heretix-api releases that still
 * apply it cut there silently, so an answer of this size may be missing
 * findings.
 */
export const LEGACY_BATCH_RESULT_CAP = 500

/**
 * Whether a package's batch-search answer lists every finding, so that an
 * alert absent from it can be treated as no longer reported. heretix-api says
 * so with `truncated` (it returns the most severe ones when a package matches
 * more than it sends, e.g. a Windows Server many months behind on updates).
 * Without the field the answer is complete only below the old cap.
 */
export function isCompleteBatchResult(r: { vulnerabilities: unknown[]; truncated?: boolean }): boolean {
  if (typeof r.truncated === "boolean") return !r.truncated
  return r.vulnerabilities.length < LEGACY_BATCH_RESULT_CAP
}

/**
 * How long an alert must stay unreported before it is resolved: three days,
 * like heretix-api's own three-run grace before it drops data, which also
 * outlasts a weekend-long data problem. A few hours short of it, so a scan
 * that runs a little early on the last day still counts.
 */
export const MISSING_GRACE_MS = (3 * 24 - 4) * 60 * 60 * 1000

/** The circuit breaker trips when at least this many alerts, and at least this share of the asset's open alerts, are ripe at once. */
export const HOLD_MIN_ALERTS = 10
export const HOLD_MIN_SHARE = 0.3

export type AbsentAlert = {
  id: string
  cause: AbsenceCause
  /** When the alert was first not reported; null the first time it is missed. */
  missingSince: Date | null
  /**
   * Whether heretix-api has read the alert's data sources again since it went missing
   * (see dataRereadSince()). An absence is confirmed only by data read after it began:
   * the grace period counts time, and a source that stopped loading (a host asleep, a
   * failing job) leaves the same gap for as long as it stays down. Left out, it is taken
   * as read again, as before heretix-api said when its sources last loaded.
   */
  dataReread?: boolean
}

export type AbsenceDecision = {
  /** Resolve now, with the cause that justifies it. */
  resolve: { id: string; cause: AbsenceCause }[]
  /** First miss of a not_reported alert: start its grace period. */
  startMissing: string[]
  /** Ripe, but the circuit breaker kept them open. */
  held: string[]
  /** Past the grace period, but its sources have not been read since it went missing: it waits for them. */
  waiting: string[]
}

export function decideAbsentAlerts(absent: AbsentAlert[], openCount: number, now: Date): AbsenceDecision {
  const resolve: AbsenceDecision["resolve"] = []
  const startMissing: string[] = []
  const ripe: string[] = []
  const waiting: string[] = []

  for (const a of absent) {
    if (a.cause !== "not_reported") {
      resolve.push({ id: a.id, cause: a.cause })
    } else if (a.missingSince === null) {
      startMissing.push(a.id)
    } else if (now.getTime() - a.missingSince.getTime() >= MISSING_GRACE_MS) {
      if (a.dataReread === false) waiting.push(a.id)
      else ripe.push(a.id)
    }
  }

  const tripped = ripe.length >= HOLD_MIN_ALERTS && ripe.length >= openCount * HOLD_MIN_SHARE
  if (tripped) return { resolve, startMissing, held: ripe, waiting }
  return { resolve: [...resolve, ...ripe.map((id) => ({ id, cause: "not_reported" as const }))], startMissing, held: [], waiting }
}

/** heretix-api's jobs that load Red Hat's data. An alert from either Red Hat source depends on all three:
 * the VEX job drops an unfixed RHEL 8 or 9 row once Red Hat lists the fix, and the advisory job of that
 * release is what brings the fixed row in. */
const RED_HAT_JOBS = ["advisory-redhat-rhel8", "advisory-redhat-rhel9", "advisory-redhat-vex"]

/** An alert source whose job is not named `advisory-<source>`. */
const ADVISORY_JOB: Record<string, string> = { paloalto: "advisory-pan" }

/**
 * The heretix-api data sources (its job names, as GET /api/v1/sources/status lists them) a
 * finding's data comes from: the sources the alert records, and for an ecosystem its OSV load
 * and, on Debian and Ubuntu, the distro's tracker. Only names heretix-api lists are returned,
 * so a source it does not know (or no longer runs) never keeps an alert open.
 */
export function relatedSources(alert: { sources: string[]; ecosystem: string | null }, known: ReadonlySet<string>): string[] {
  const ids: string[] = []
  for (const s of alert.sources) {
    if (s === "red-hat" || s === "red-hat-vex") ids.push(...RED_HAT_JOBS)
    else if (s === "osv") continue // by its ecosystem, below
    else if (known.has(s)) ids.push(s)
    else ids.push(ADVISORY_JOB[s] ?? `advisory-${s}`)
  }
  const base = alert.ecosystem?.split(":")[0]
  if (base) {
    ids.push(`osv-${base}`)
    if (base === "Debian") ids.push("debian-tracker")
    if (base === "Ubuntu") ids.push("ubuntu-tracker")
  }
  return [...new Set(ids)].filter((id) => known.has(id))
}

/** Whether each of the sources has completed a run after `since`. A source that never completed one has not. */
export function dataRereadSince(ids: string[], lastSuccess: ReadonlyMap<string, Date | null>, since: Date): boolean {
  return ids.every((id) => {
    const at = lastSuccess.get(id)
    return at != null && at.getTime() > since.getTime()
  })
}

/** When a not_reported alert becomes eligible for automatic resolution. */
export function graceEndsAt(missingSince: Date): Date {
  return new Date(missingSince.getTime() + MISSING_GRACE_MS)
}

import { isSafeToken } from "@/lib/remediation-plan"

/**
 * What heretix-cli remediate reports of a run on a host: a summary, never its log or the commands'
 * output (those stay on the host). It is the cli's own account. A run that applied something is
 * kept as one line of the audit log; the last one also says why updates were left out
 * (lib/update-notes.ts). The versions it changed reach heretix-management through the upload that
 * follows an apply, as for any import.
 */
export const RUN_REPORT_SCHEMA = 1
export const RUN_REPORT_MAX_BYTES = 256 * 1024

export type RunReportStep = {
  /** The source package the update is for: what the audit line names. */
  sourcePackage: string
  status: string
  result: string
  findings: { total: number; kev: number }
  /** The host's repositories do not offer the fix; `newest` is what they have. */
  notOffered: boolean
  newest: string
  /** The version the plan asked for. */
  needs: string
}

export type RunReport = {
  hostname: string
  run: string
  cliVersion: string
  result: string
  exitCode: number
  /** The run applied nothing. */
  checkOnly: boolean
  /** The repositories answered for every step, so one without `notOffered` is on offer. */
  repositoriesAsked: boolean
  steps: RunReportStep[]
  alerts: { before: { open: number; kev: number }; after: { open: number; kev: number } | null }
  restart: { services: string[]; processes: string[] }
  reboot: boolean
}

// A systemd unit or process name, as the plan gives it.
const UNIT = /^[A-Za-z0-9@._:\\-]+$/
const WORD = /^[a-z0-9-]{1,40}$/
// Up to three versions, as "1.2-3, 1.2-4".
const VERSIONS = /^[A-Za-z0-9.+_:~^-]+(, [A-Za-z0-9.+_:~^-]+){0,2}$/
const MAX_STEPS = 1000
const MAX_NAMES = 10

function count(v: unknown): number {
  return Number.isInteger(v) && (v as number) >= 0 ? (v as number) : 0
}
function word(v: unknown): string {
  return typeof v === "string" && WORD.test(v) ? v : ""
}
function counts(v: unknown): { open: number; kev: number } | null {
  if (!v || typeof v !== "object") return null
  const o = v as Record<string, unknown>
  return { open: count(o.open), kev: count(o.kev) }
}
function names(v: unknown, ok: (s: string) => boolean): string[] {
  return Array.isArray(v) ? v.filter((s): s is string => typeof s === "string" && ok(s)).slice(0, 200) : []
}

/** The report a request carries, or the reason it is refused. Unknown fields are dropped. */
export function parseRunReport(body: unknown): { report: RunReport } | { error: string } {
  if (!body || typeof body !== "object") return { error: "Body must be a JSON object" }
  const b = body as Record<string, unknown>
  if (b.schema !== RUN_REPORT_SCHEMA) return { error: `schema must be ${RUN_REPORT_SCHEMA}` }
  const hostname = typeof b.hostname === "string" ? b.hostname.trim() : ""
  if (!hostname) return { error: "hostname is required" }
  if (!Array.isArray(b.steps)) return { error: "steps must be an array" }
  if (b.steps.length > MAX_STEPS) return { error: `At most ${MAX_STEPS} steps` }

  const steps: RunReportStep[] = b.steps.map((s) => {
    const o = (s && typeof s === "object" ? s : {}) as Record<string, unknown>
    const f = (o.findings && typeof o.findings === "object" ? o.findings : {}) as Record<string, unknown>
    return {
      sourcePackage: typeof o.sourcePackage === "string" && isSafeToken(o.sourcePackage) ? o.sourcePackage : "?",
      status: word(o.status),
      result: word(o.result),
      findings: { total: count(f.total), kev: count(f.kev) },
      notOffered: o.notOffered === true,
      newest: typeof o.newest === "string" && o.newest.length <= 300 && VERSIONS.test(o.newest) ? o.newest : "",
      needs: typeof o.needs === "string" && o.needs.length <= 100 && isSafeToken(o.needs) ? o.needs : "",
    }
  })
  const alerts = (b.alerts && typeof b.alerts === "object" ? b.alerts : {}) as Record<string, unknown>
  const restart = (b.restart && typeof b.restart === "object" ? b.restart : {}) as Record<string, unknown>
  return {
    report: {
      hostname,
      run: typeof b.run === "string" && /^[A-Za-z0-9-]{1,64}$/.test(b.run) ? b.run : "",
      cliVersion: typeof b.cliVersion === "string" && /^[A-Za-z0-9.+_-]{1,40}$/.test(b.cliVersion) ? b.cliVersion : "",
      result: word(b.result),
      exitCode: count(b.exitCode),
      checkOnly: b.checkOnly === true,
      repositoriesAsked: b.repositoriesAsked === true,
      steps,
      alerts: { before: counts(alerts.before) ?? { open: 0, kev: 0 }, after: counts(alerts.after) },
      restart: { services: names(restart.services, (s) => UNIT.test(s)), processes: names(restart.processes, (s) => UNIT.test(s)) },
      reboot: b.reboot === true,
    },
  }
}

function list(keys: string[]): string {
  const shown = keys.slice(0, MAX_NAMES).join(", ")
  return keys.length > MAX_NAMES ? `${shown}, +${keys.length - MAX_NAMES} more` : shown
}

/** The source packages a run changed or tried to, by how it ended; `failed` is what needs a look. */
export function runOutcome(r: RunReport) {
  const of = (ok: (s: RunReportStep) => boolean) => r.steps.filter(ok).map((s) => s.sourcePackage)
  const fixed = of((s) => s.status === "applied" && s.result === "fixed")
  // Changed, with no version to judge it by (a kernel's metapackage).
  const updated = of((s) => s.status === "applied" && s.result === "updated")
  const notFixed = of((s) => s.status === "applied" && s.result !== "fixed" && s.result !== "updated")
  const failed = of((s) => s.status === "failed")
  return { fixed, updated, notFixed, failed, bad: notFixed.length + failed.length > 0 }
}

/** What the asset page keeps of a run: "3 fixed (openssl, curl, sudo), 1 failed (glibc)". Null when it tried nothing. */
export function runSummary(r: RunReport): { summary: string; failed: boolean } | null {
  const o = runOutcome(r)
  const parts = ([["fixed", o.fixed], ["updated", o.updated], ["not fixed", o.notFixed], ["failed", o.failed]] as const)
    .filter(([, keys]) => keys.length > 0)
    .map(([word, keys]) => `${keys.length} ${word} (${list(keys)})`)
  return parts.length > 0 ? { summary: parts.join(", ").slice(0, 1000), failed: o.bad } : null
}

/**
 * The audit log line for a run, e.g. `2 fixed (openssl, curl), 1 failed (glibc); findings 12 -> 4
 * (KEV 2 -> 0); restart: nginx.service; reboot needed; result not-all-fixed, exit 1; heretix-cli
 * 0.13.0, run 1a2b...`. Said to be the cli's report: heretix-management did not see it happen.
 */
export function runDetail(r: RunReport): string {
  const applied = r.steps.filter((s) => s.status === "applied")
  const fixed = applied.filter((s) => s.result === "fixed").map((s) => s.sourcePackage)
  const updated = applied.filter((s) => s.result === "updated").map((s) => s.sourcePackage)
  const notFixed = applied.filter((s) => s.result !== "fixed" && s.result !== "updated").map((s) => s.sourcePackage)
  const failed = r.steps.filter((s) => s.status === "failed").map((s) => s.sourcePackage)
  const notOffered = r.steps.filter((s) => s.notOffered).map((s) => s.sourcePackage)
  const skipped = r.steps.filter((s) => s.status === "skipped" && !s.notOffered).length

  const parts: string[] = []
  const outcome: string[] = []
  if (fixed.length) outcome.push(`${fixed.length} fixed (${list(fixed)})`)
  if (updated.length) outcome.push(`${updated.length} updated (${list(updated)})`)
  if (notFixed.length) outcome.push(`${notFixed.length} not fixed (${list(notFixed)})`)
  if (failed.length) outcome.push(`${failed.length} failed (${list(failed)})`)
  if (notOffered.length) outcome.push(`${notOffered.length} not offered by the repositories (${list(notOffered)})`)
  if (skipped) outcome.push(`${skipped} skipped`)
  parts.push(outcome.length ? outcome.join(", ") : "no update applied")

  const { before, after } = r.alerts
  parts.push(after
    ? `findings ${before.open} -> ${after.open} (KEV ${before.kev} -> ${after.kev})`
    : `findings ${before.open} before (KEV ${before.kev}), after not known`)
  if (r.restart.services.length) parts.push(`restart: ${list(r.restart.services)}`)
  if (r.restart.processes.length) parts.push(`processes to restart: ${list(r.restart.processes)}`)
  if (r.reboot) parts.push("reboot needed")
  parts.push(`result ${r.result || "unknown"}, exit ${r.exitCode}`)
  parts.push(`reported by heretix-cli${r.cliVersion ? ` ${r.cliVersion}` : ""}${r.run ? `, run ${r.run}` : ""}`)
  return parts.join("; ").slice(0, 2000)
}

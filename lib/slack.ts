import { prisma } from "@/lib/db"
import { fetchNoRedirect, RedirectRefusedError } from "@/lib/fetch-no-redirect"
import { logger } from "@/lib/logger"
import { getAlertSeverityTier } from "@/lib/severity"
import type { SourceStatus } from "@/lib/heretix-api"
import { parseCountUnit, type CountUnit } from "@/lib/count-unit"
import type { RunReport } from "@/lib/remediation-run"

export type AlertSummary = {
  packageName: string
  packageVersion?: string | null
  /** The source package the binary package was built from, when it has one. */
  sourcePackage?: string | null
  /** Set when the entry stands for several binary packages of one source (groupByFinding). */
  binaries?: string[]
  externalId: string
  severity: string | null
  cvssScore: number | null
  /** On the CISA KEV list. */
  isKev?: boolean
  /** Why it is listed, where the trigger needs saying (a reopened alert: what reopened it). */
  note?: string
}

/**
 * Text from the data (asset, package and tag names, errors) as part of a message: one line, and
 * nothing Slack reads as a mention ("<!channel>") or a link. Applied after any cut in length.
 */
function slackText(s: string): string {
  return s.replace(/[\s\x00-\x1f\x7f]+/g, " ").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
}

/**
 * A name a host reported, as code: Slack makes a link of plain text that looks like a domain
 * ("evil.com" is a valid process name), but not inside a code span.
 */
function slackCode(s: string): string {
  return `\`${slackText(s).replace(/`/g, "'")}\``
}

type TriggerType = "detected" | "severity_changed" | "kev_added" | "fix_available" | "scan_held" | "reopened"

const SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

// An alert's tier as a Slack-facing key (getAlertSeverityTier, like the rest
// of the app); N/A is UNKNOWN.
function severityKey(a: { severity: string | null; cvssScore: number | null }): string {
  const tier = getAlertSeverityTier(a.severity, a.cvssScore)
  return tier === "na" ? "UNKNOWN" : tier.toUpperCase()
}

const TIER_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]

/**
 * The alerts as findings (lib/count-unit.ts): one entry per source package, version and
 * vulnerability, named after the source package and listing its binary packages. Members share
 * the vulnerability; if their severity differs the most severe is kept.
 */
export function groupByFinding(alerts: AlertSummary[]): AlertSummary[] {
  const byKey = new Map<string, AlertSummary & { binaries: string[] }>()
  for (const a of alerts) {
    const source = a.sourcePackage ?? a.packageName
    const key = [source, a.packageVersion ?? "", a.externalId].join("\x1f")
    const found = byKey.get(key)
    if (!found) {
      byKey.set(key, { ...a, packageName: source, binaries: [a.packageName] })
      continue
    }
    if (!found.binaries.includes(a.packageName)) found.binaries.push(a.packageName)
    if (TIER_ORDER.indexOf(severityKey(a)) < TIER_ORDER.indexOf(severityKey(found))) {
      found.severity = a.severity
      found.cvssScore = a.cvssScore
    }
    if (!found.note && a.note) found.note = a.note
    if (a.isKev) found.isKev = true
  }
  return [...byKey.values()]
}

/** "openssl 3.0.7", with the number of binary packages when the entry stands for several. */
function packageLabel(a: AlertSummary): string {
  const pkg = a.packageVersion ? `${a.packageName} ${a.packageVersion}` : a.packageName
  return a.binaries && a.binaries.length > 1 ? `${pkg} (${a.binaries.length} packages)` : pkg
}

function meetsMinSeverity(alert: AlertSummary, min: string): boolean {
  if (min === "ALL") return true
  const alertIdx = SEVERITY_ORDER.indexOf(severityKey(alert))
  if (alertIdx < 0) return false // N/A never meets a minimum
  return alertIdx >= SEVERITY_ORDER.indexOf(min.toUpperCase())
}

type AlertNotice = {
  assetName: string
  assetTagIds: string[]
  triggerType: TriggerType
  alerts: AlertSummary[]
}

/** Never throws: a message that cannot be sent is logged, and the scan or refresh it is about goes on. */
export async function notifySlackIfNeeded(params: AlertNotice): Promise<void> {
  try {
    await sendAlertNotice(params)
  } catch (err) {
    logSlackFailure(params.triggerType, err, { asset: params.assetName, alerts: params.alerts.length })
  }
}

/** The one place a lost message shows: nobody is waiting for it. */
export function logSlackFailure(message: string, err: unknown, data: object = {}): void {
  logger.warn("Slack notification not sent", { message, ...data, error: err instanceof Error ? err.message : String(err) })
}

/** Settings → Notifications → Target Assets. */
function passesTagFilter(cfg: Record<string, string>, assetTagIds: string[]): boolean {
  if (cfg.SLACK_FILTER_TYPE !== "tag") return true
  try {
    const wanted: unknown = JSON.parse(cfg.SLACK_TAG_IDS ?? "[]")
    return Array.isArray(wanted) && assetTagIds.some((id) => wanted.includes(id))
  } catch {
    return false
  }
}

async function sendAlertNotice(params: AlertNotice): Promise<void> {
  const { assetName, assetTagIds, triggerType, alerts } = params

  const settings = await prisma.setting.findMany({
    where: { key: { startsWith: "SLACK_" } },
  })
  const cfg = Object.fromEntries(settings.map((s) => [s.key, s.value]))

  if (cfg.SLACK_ENABLED !== "true") return
  if (!cfg.SLACK_WEBHOOK_URL) return

  if (!passesTagFilter(cfg, assetTagIds)) return

  // Severity filter (kev_added and scan_held bypass it: a held scan is about the
  // scan's data, whatever the severity of the alerts it kept open)
  const minSeverity = cfg.SLACK_MIN_SEVERITY ?? "ALL"
  const filtered = triggerType === "kev_added" || triggerType === "scan_held"
    ? alerts
    : alerts.filter((a) => meetsMinSeverity(a, minSeverity))

  if (filtered.length === 0) return

  // SLACK_COUNT_UNIT: count by binary package (every alert, the default) or by source package.
  const unit = parseCountUnit(cfg.SLACK_COUNT_UNIT)
  const tagRows = assetTagIds.length > 0
    ? await prisma.tag.findMany({ where: { id: { in: assetTagIds } }, select: { name: true }, orderBy: { name: "asc" } })
    : []
  const text = buildMessage(
    assetName, triggerType, unit === "source" ? groupByFinding(filtered) : filtered, unit, tagRows.map((t) => t.name)
  )

  await postToSlack(cfg.SLACK_WEBHOOK_URL, text)
}

const TIER_EMOJI: Record<string, string> = { CRITICAL: "🔴", HIGH: "🟠", MEDIUM: "🟡", LOW: "🔵", UNKNOWN: "⚪" }

// How many entries a message lists, tags it names and packages it summarizes. The rest is counted.
const MAX_LISTED = 10
const MAX_TAGS = 5
const MAX_PACKAGES = 5

/** "Tags: production, web (+2)", or nothing for an asset without tags. */
function tagLine(tags: string[]): string {
  if (tags.length === 0) return ""
  const shown = tags.slice(0, MAX_TAGS).map(slackText).join(", ")
  return `Tags: ${shown}${tags.length > MAX_TAGS ? ` (+${tags.length - MAX_TAGS})` : ""}\n`
}

/**
 * The part every alert message shares: the count per severity, the most severe entries (highest
 * score first, KEV first among equals) and, when there is more than one, the packages with most.
 */
function summaryBody(alerts: AlertSummary[]): string {
  const perTier = new Map<string, number>()
  for (const a of alerts) perTier.set(severityKey(a), (perTier.get(severityKey(a)) ?? 0) + 1)
  const counts = TIER_ORDER.filter((t) => perTier.has(t))
    .map((t) => `${TIER_EMOJI[t]} ${t} ${perTier.get(t)}`)
    .join("  |  ")

  const ranked = [...alerts].sort(
    (x, y) =>
      TIER_ORDER.indexOf(severityKey(x)) - TIER_ORDER.indexOf(severityKey(y)) ||
      (y.cvssScore ?? -1) - (x.cvssScore ?? -1) ||
      Number(y.isKev ?? false) - Number(x.isKev ?? false)
  )
  const lines = ranked.slice(0, MAX_LISTED).map((a) => {
    const tier = severityKey(a)
    return `${TIER_EMOJI[tier]} ${slackText(a.externalId)}  ${slackText(packageLabel(a))}  ${tier}${a.isKev ? "  🔥 KEV" : ""}${a.note ? `  (${slackText(a.note)})` : ""}`
  })
  const more = alerts.length > lines.length ? `\n…and ${alerts.length - lines.length} more` : ""

  const perPackage = new Map<string, number>()
  for (const a of alerts) perPackage.set(a.packageName, (perPackage.get(a.packageName) ?? 0) + 1)
  const packages = perPackage.size > 1
    ? "\n\nMost affected packages\n" +
      [...perPackage.entries()]
        .sort((x, y) => y[1] - x[1])
        .slice(0, MAX_PACKAGES)
        .map(([name, n]) => `${slackText(name)} (${n})`)
        .join(", ")
    : ""

  return `${counts}\n\nTop by severity\n${lines.join("\n")}${more}${packages}`
}

export function buildMessage(
  assetName: string,
  triggerType: TriggerType,
  alerts: AlertSummary[],
  unit: CountUnit = "binary",
  tags: string[] = []
): string {
  const ts = new Date().toISOString()
  // Said in every headline counted by source, so a count is never read in the other unit.
  const bySource = unit === "source" ? " (by source package)" : ""
  const body = summaryBody(alerts)
  const tagsLine = tagLine(tags)

  if (triggerType === "scan_held") {
    const intro = "heretix-api stopped reporting an unusually large share of this asset's open alerts although their packages did not change, so none of them were auto-resolved. Check heretix-api's data."
    return `⛔ *Scan kept ${alerts.length} alert(s) open${bySource}* on *${slackText(assetName)}*\n${tagsLine}\n${intro}\n\n${body}\n\n${ts}`
  }

  const headline =
    triggerType === "reopened" ? `🔁 *${alerts.length} alert(s) reopened${bySource}*`
    : triggerType === "fix_available" ? `🩹 *${alerts.length} alert(s) now have a fix${bySource}*`
    : triggerType === "kev_added" ? `🔴 *${alerts.length} alert(s) added to CISA KEV${bySource}*`
    : triggerType === "detected" ? `🚨 *${alerts.length} new alert(s) detected${bySource}*`
    : `⚠️ *${alerts.length} alert(s) severity changed${bySource}*`
  return `${headline} on *${slackText(assetName)}*\n${tagsLine}\n${body}\n\n${ts}`
}

export async function testSlackWebhook(url: string): Promise<void> {
  // Someone is waiting for the answer, so a rate limit is told and not waited out.
  await postToSlack(url, "✅ heretix-management Slack test successful", { retry: false })
}

export type ScanFailure = { assetName: string; error: string }

/**
 * One message for a whole scheduled scan run, not one per asset: when heretix-api is
 * down every asset fails the same way, and seventeen identical messages say less than
 * one. Failures are grouped by their error.
 */
export function buildScanFailureMessage(total: number, failures: ScanFailure[], now = new Date()): string {
  const groups = new Map<string, string[]>()
  for (const f of failures) {
    const error = f.error.split("\n")[0].trim().slice(0, 160) || "unknown error"
    groups.set(error, [...(groups.get(error) ?? []), f.assetName])
  }
  const lines = [...groups.entries()]
    .sort((a, b) => b[1].length - a[1].length)
    .slice(0, 5)
    .map(([error, names]) => {
      const shown = names.slice(0, 4).map(slackText).join(", ")
      const more = names.length > 4 ? `, and ${names.length - 4} more` : ""
      return `• ${names.length} × ${slackText(error)}  (${shown}${more})`
    })
  const hidden = groups.size - lines.length
  return [
    `⛔ *Scheduled scan failed for ${failures.length} of ${total} asset(s)*`,
    "",
    ...lines,
    ...(hidden > 0 ? [`• and ${hidden} other error(s)`] : []),
    "",
    "These assets were not scanned; their alerts stay as they were. Each asset page has the details under Scan History.",
    now.toISOString(),
  ].join("\n")
}

/** The webhook, when Slack is on. Scan failures are about the system, so the tag and severity filters do not apply. */
async function slackWebhookUrl(): Promise<string | null> {
  const settings = await prisma.setting.findMany({ where: { key: { in: ["SLACK_ENABLED", "SLACK_WEBHOOK_URL"] } } })
  const cfg = Object.fromEntries(settings.map((s) => [s.key, s.value]))
  return cfg.SLACK_ENABLED === "true" && cfg.SLACK_WEBHOOK_URL ? cfg.SLACK_WEBHOOK_URL : null
}

const RETRY_DEFAULT_SECONDS = 5
const RETRY_MAX_SECONDS = 30

/**
 * Sends one message; throws when Slack did not take it. Slack allows about one a second per webhook
 * and answers the next with 429 and a Retry-After, which a scan of many assets meets: that is
 * waited for once.
 */
async function postToSlack(url: string, text: string, { retry = true } = {}): Promise<void> {
  const send = async () => {
    try {
      return await fetchNoRedirect(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
        signal: AbortSignal.timeout(5_000),
      })
    } catch (err) {
      if (err instanceof RedirectRefusedError) throw err
      // The webhook URL is a secret, and an error about the URL quotes it.
      throw new Error((err instanceof Error ? err.message : String(err)).replaceAll(url, "the webhook URL"))
    }
  }
  let res = await send()
  if (res.status === 429 && retry) {
    const asked = Number(res.headers.get("retry-after"))
    const seconds = asked > 0 ? Math.min(asked, RETRY_MAX_SECONDS) : RETRY_DEFAULT_SECONDS
    await new Promise((resolve) => setTimeout(resolve, seconds * 1000))
    res = await send()
  }
  if (!res.ok) throw new Error(`Slack returned ${res.status}`)
}

export async function notifySlackScanFailures(params: { total: number; failures: ScanFailure[] }): Promise<void> {
  if (params.failures.length === 0) return
  const url = await slackWebhookUrl()
  if (!url) return
  await postToSlack(url, buildScanFailureMessage(params.total, params.failures))
}

/** The scheduled scan could not run at all (the asset list could not be read, say). */
export async function notifySlackScanNotRun(error: string): Promise<void> {
  const url = await slackWebhookUrl()
  if (!url) return
  const reason = slackText(error.split("\n")[0].slice(0, 300))
  await postToSlack(url, `⛔ *Scheduled scan could not run*\n\n${reason}\n\n${new Date().toISOString()}`)
}

/** The scheduled metadata refresh failed: heretix-api could not be reached for most lookups, or the refresh stopped with an error. */
export async function notifySlackRefreshFailed(params: { total: number; failed: number; error?: string | null }): Promise<void> {
  const url = await slackWebhookUrl()
  if (!url) return
  const what = params.error
    ? slackText(params.error.split(/\r?\n/)[0].slice(0, 300))
    : `${params.failed} of ${params.total} vulnerability lookups failed`
  const text = [
    "⛔ *Scheduled metadata refresh failed*",
    "",
    what,
    "",
    "CVSS, severity, EPSS and KEV on the alerts are as the last successful refresh left them, so SLA due dates may be out of date. Check that heretix-api is reachable.",
    new Date().toISOString(),
  ].join("\n")
  await postToSlack(url, text)
}

/**
 * heretix-api's data sources that started or stopped being a problem (lib/source-status.ts).
 * Findings from a source that is failing or stale are missing or out of date, whatever
 * the alerts say, so it is not filtered by tag or severity.
 */
export function buildSourceChangesMessage(
  changes: { failing: SourceStatus[]; recovered: SourceStatus[] },
  now = new Date(),
): string {
  const lines: string[] = []
  if (changes.failing.length > 0) {
    lines.push(`⛔ *${changes.failing.length} heretix-api data source(s) not updating*`, "")
    for (const s of changes.failing) {
      const since = s.lastSuccessAt ? `last updated ${s.lastSuccessAt.slice(0, 16).replace("T", " ")} UTC` : "never updated"
      const why = s.state === "failed"
        ? `failed ${s.consecutiveFailures} times in a row${s.error ? `: ${slackText(s.error.split(/\r?\n/)[0].slice(0, 200))}` : ""}`
        : "no successful run within its limit"
      lines.push(`• *${slackText(s.label)}*: ${why} (${since})`)
    }
    lines.push("", "Findings from these sources are missing or out of date until they update. heretix-api's dashboard has the details.")
  }
  if (changes.recovered.length > 0) {
    if (lines.length > 0) lines.push("")
    lines.push(`✅ *${changes.recovered.length} heretix-api data source(s) updating again*: ${changes.recovered.map((s) => slackText(s.label)).join(", ")}`)
  }
  lines.push("", now.toISOString())
  return lines.join("\n")
}

/** Whether the message was sent: false when Slack is off. Throws when Slack refused it. */
export async function notifySlackSourceChanges(changes: { failing: SourceStatus[]; recovered: SourceStatus[] }): Promise<boolean> {
  const url = await slackWebhookUrl()
  if (!url) return false
  await postToSlack(url, buildSourceChangesMessage(changes))
  return true
}

/** The Slack settings, or null when it is off. */
async function slackConfig(): Promise<Record<string, string> | null> {
  const settings = await prisma.setting.findMany({ where: { key: { startsWith: "SLACK_" } } })
  const cfg = Object.fromEntries(settings.map((s) => [s.key, s.value]))
  return cfg.SLACK_ENABLED === "true" && cfg.SLACK_WEBHOOK_URL ? cfg : null
}

const day = (d: Date) => d.toISOString().slice(0, 10)
const minute = (d: Date) => `${d.toISOString().slice(0, 16).replace("T", " ")} UTC`

/** Up to MAX_LISTED names a host reported, "`a`, `b` (+3)". */
function codeList(names: string[]): string {
  return names.slice(0, MAX_LISTED).map(slackCode).join(", ") + (names.length > MAX_LISTED ? ` (+${names.length - MAX_LISTED})` : "")
}

/**
 * What heretix-cli remediate says it applied on a host. It is the host's own account, which the
 * headline says: heretix-management did not see it happen.
 */
export function buildRunMessage(assetName: string, r: RunReport, tags: string[] = [], now = new Date()): string {
  const of = (ok: (s: RunReport["steps"][number]) => boolean) => r.steps.filter(ok).map((s) => s.sourcePackage)
  const applied = (result: string) => of((s) => s.status === "applied" && s.result === result)
  const fixed = applied("fixed")
  const updated = applied("updated")
  const failed = of((s) => s.status === "failed")
  const notFixed = of((s) => s.status === "applied" && s.result !== "fixed" && s.result !== "updated")
  const bad = failed.length + notFixed.length > 0

  const lines = [`${bad ? "⚠️" : "🛠️"} *${slackText(assetName)}* reports that it applied updates${bad ? ", not all with success" : ""}`]
  const tagsLine = tagLine(tags)
  if (tagsLine) lines.push(tagsLine.trimEnd())
  lines.push("")
  if (fixed.length) lines.push(`✅ Fixed: ${codeList(fixed)}`)
  if (updated.length) lines.push(`✅ Updated: ${codeList(updated)}`)
  if (notFixed.length) lines.push(`❌ Not fixed: ${codeList(notFixed)}`)
  if (failed.length) lines.push(`❌ Failed: ${codeList(failed)}`)
  const { before, after } = r.alerts
  if (after) lines.push(`Open findings: ${before.open} → ${after.open} (KEV ${before.kev} → ${after.kev})`)

  const restart = [...r.restart.services, ...r.restart.processes]
  if (r.reboot || restart.length) {
    lines.push("", "*To do* (the old code keeps running until then):")
    if (r.reboot) lines.push("🔄 Reboot the host")
    if (restart.length) lines.push(`🔄 Restart ${codeList(restart)}`)
  }
  if (bad) lines.push("", "The log is on the host, in `/var/log/heretix-cli`.")
  lines.push("", now.toISOString())
  return lines.join("\n")
}

/** Never throws. The severity filter does not apply: this is about what was done, not about an alert. */
export async function notifySlackRun(asset: { name: string; tagIds: string[] }, report: RunReport): Promise<void> {
  try {
    if (!report.steps.some((s) => s.status === "applied" || s.status === "failed")) return
    const cfg = await slackConfig()
    if (!cfg || !passesTagFilter(cfg, asset.tagIds)) return
    const tags = asset.tagIds.length > 0
      ? await prisma.tag.findMany({ where: { id: { in: asset.tagIds } }, select: { name: true }, orderBy: { name: "asc" } })
      : []
    await postToSlack(cfg.SLACK_WEBHOOK_URL, buildRunMessage(asset.name, report, tags.map((t) => t.name)))
  } catch (err) {
    logSlackFailure("updates applied", err, { asset: asset.name })
  }
}

export type SilentHost = { id: string; name: string; hostname: string; lastReport: Date; tagIds: string[] }

export function buildSilentHostsMessage(hosts: SilentHost[], now = new Date()): string {
  const lines = hosts.slice(0, MAX_LISTED).map((h) => {
    const host = h.hostname === h.name ? "" : ` (${slackCode(h.hostname)})`
    return `• *${slackText(h.name)}*${host}: last report ${minute(h.lastReport)}`
  })
  if (hosts.length > lines.length) lines.push(`…and ${hosts.length - lines.length} more`)
  return [
    `🔇 *${hosts.length} host(s) stopped reporting*`,
    "",
    ...lines,
    "",
    "They are set up to report every night, and nothing has come for two days: new vulnerable packages on them go unseen, and updates may not be applied. `sudo heretix-cli schedule status` on the host shows the last run. For a host that is gone, delete the asset.",
    now.toISOString(),
  ].join("\n")
}

/** The ids of the hosts announced: none when Slack is off, and not those the tag filter leaves out. Throws when Slack refused the message. */
export async function notifySlackSilentHosts(hosts: SilentHost[]): Promise<string[]> {
  const cfg = await slackConfig()
  if (!cfg) return []
  const wanted = hosts.filter((h) => passesTagFilter(cfg, h.tagIds))
  if (wanted.length === 0) return []
  await postToSlack(cfg.SLACK_WEBHOOK_URL, buildSilentHostsMessage(wanted))
  return wanted.map((h) => h.id)
}

export type ExpiringToken = { name: string; scopes: string[]; expiresAt: Date; lastUsedAt: Date | null }

export function buildTokensMessage(tokens: ExpiringToken[], now = new Date()): string {
  const lines = tokens.slice(0, MAX_LISTED).map((t) => {
    const used = t.lastUsedAt ? `last used ${day(t.lastUsedAt)}` : "never used"
    return `• *${slackText(t.name)}* (${t.scopes.map(slackText).join(", ")}): expires ${day(t.expiresAt)}, ${used}`
  })
  if (tokens.length > lines.length) lines.push(`…and ${tokens.length - lines.length} more`)
  return [
    `🔑 *${tokens.length} access token(s) expire within 14 days*`,
    "",
    ...lines,
    "",
    "What uses them stops working then. Create new ones under Settings → Access Tokens, and give them to the hosts (`heretix-cli schedule on`) and CI jobs that use the old ones.",
    now.toISOString(),
  ].join("\n")
}

/** Whether the message was sent: false when Slack is off. Throws when Slack refused it. */
export async function notifySlackTokensExpiring(tokens: ExpiringToken[], now = new Date()): Promise<boolean> {
  const url = await slackWebhookUrl()
  if (!url) return false
  await postToSlack(url, buildTokensMessage(tokens, now))
  return true
}

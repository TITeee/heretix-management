import { prisma } from "@/lib/db"
import type { CountUnit } from "@/lib/count-unit"
import { loadOpenPlan } from "@/lib/remediation-data"
import { splitReleaseTargets, type RemediationAction, type RemediationKind, type RemediationPlan } from "@/lib/remediation"
import { getScanStatuses } from "@/lib/scan-status"
import { DEFAULT_SLA_CONFIG, type SlaConfig, type SlaMode } from "@/lib/sla"
import { INTERNET_FACING_TAG } from "@/lib/default-tags"
import {
  acceptedRisks, flows, maliciousOpen, noFixRisks, openAt, openNow,
  type Flows, type OpenNow,
} from "./history"
import { previousPeriod, trendPoints, type ReportPeriod } from "./period"
import { judge, type Status } from "./status"

/**
 * The executive summary: where the fleet stands now, what happened in the period and the one
 * before it, and what needs a decision, for all assets and for each chosen asset tag.
 *
 * The headline unit is a change to make (the Remediation tab's groups), since one kernel
 * update can stand for thousands of findings. A change can only be worked out from the
 * findings as they are now, so the trend and the comparison with the previous period count
 * findings instead.
 */

/** A finding this far past its due date is listed as needing a decision. */
export const OVERDUE_LONG_DAYS = 30
/** A finding open this long is counted as aged. */
export const AGED_DAYS = 90
/** An asset not scanned for this long is listed as having a gap. */
export const SCAN_STALE_DAYS = 7
export { INTERNET_FACING_TAG }
/** The default tag marking the assets the business cannot do without (prisma/seed.ts). */
export const MISSION_CRITICAL_TAG = "Mission Critical"

const DAY_MS = 24 * 60 * 60 * 1000
const LIST_LIMIT = 10
const TOP_ASSETS = 5
/** Assets named in a row of the no-fix list; the rest are counted. */
const NO_FIX_ASSETS = 3
const PLAN_CONCURRENCY = 4

export type ScopeKind = "all" | "tag" | "untagged"

export type PeriodNumbers = {
  detected: number
  resolved: number
  resolvedWithDue: number
  resolvedOnTime: number
  /** Share of the findings resolved in the period that met their due date; null with none. */
  onTimeRate: number | null
  /** Mean days from detection to resolution; null when none was resolved. */
  mttrCriticalDays: number | null
  mttrHighDays: number | null
  /** Median days from detection to resolution, to a tenth of a day; null when none was resolved. */
  medianCriticalDays: number | null
  medianHighDays: number | null
  accepted: number
  ignoredOther: number
}

export type ScopeNumbers = {
  key: string
  kind: ScopeKind
  label: string
  assets: number
  open: { alerts: number; kev: number; critical: number; malicious: number; overdue: number; kevOverdue: number; overdueLong: number; nextUpgrade: number }
  fixes: { changes: number; alerts: number; kevChanges: number; kevAlerts: number }
  noFix: { alerts: number; kev: number; critical: number }
  period: PeriodNumbers
  previous: PeriodNumbers
  /** Open findings at each of ExecutiveReport.trendPoints. */
  trend: number[]
  /** Of those, the ones past their due date, and the ones open over AGED_DAYS, at each point. */
  trendOverdue: number[]
  trendAged: number[]
  /** Action needed, behind target or on track, and why (status.ts). */
  status: Status
}

export type ChangeToMake = { kind: RemediationKind; target: string; version: string | null; alerts: number; kev: number }

/** An asset in a list, with the default tags that mark it. */
type AssetRef = { assetId: string; assetName: string; internetFacing: boolean; missionCritical: boolean }

type AssetSummary = AssetRef & { kev: number; critical: number; alerts: number; changes: number; firstChange: ChangeToMake | null }

/** The assets carrying a default tag, with the known exploited or Critical findings open on them. */
export type TaggedAssets = {
  tagFound: boolean
  assets: number
  kev: number
  critical: number
  rows: AssetSummary[]
}

export type ExecutiveReport = {
  generatedAt: Date
  /** What a finding is here: an alert per binary package, or one per source package (lib/count-unit.ts). */
  unit: CountUnit
  period: ReportPeriod
  previousPeriod: ReportPeriod
  trendPoints: Date[]
  /** When finding metadata (CVSS, EPSS, KEV) was last refreshed from heretix-api. */
  lastMetadataRefresh: Date | null
  /** The share of findings to resolve by their due date (the SLA settings), 0 to 1. */
  onTimeTarget: number
  /** What due dates follow, by the SLA settings: the severity, or BOD 26-04. */
  slaMode: SlaMode
  /** The tags whose assets the report covers; empty when it covers every asset. */
  tags: { id: string; name: string }[]
  /** The assets covered first, then each tag (and, covering every asset, the assets with none). */
  scopes: ScopeNumbers[]
  decisions: {
    /** One row per package and vendor status; assets holds the first few, the most important first. */
    noFix: { total: number; rows: { target: string; fixStatus: string | null; assetCount: number; assets: AssetRef[]; alerts: number; kev: number; critical: number }[] }
    longOverdue: { total: number; rows: (AssetRef & { alerts: number; oldestDue: Date | null })[] }
    /** collected: the packages came from an SBOM, so a null inventoryAt is a time not known rather than none to give. */
    scanGaps: { total: number; rows: (AssetRef & { collected: boolean; inventoryAt: Date | null; lastScanAt: Date | null; lastScanFailed: boolean })[] }
    malicious: { total: number; rows: (AssetRef & { packageName: string; packageVersion: string; ecosystem: string; externalId: string })[] }
  }
  internetFacing: TaggedAssets
  missionCritical: TaggedAssets
  acceptedRisks: {
    total: number
    rows: (AssetRef & { target: string; alerts: number; kev: number; critical: number; acceptedAt: Date | null; acceptedBy: string | null; reason: string | null })[]
  }
  topAssets: AssetSummary[]
}

type AssetInfo = { id: string; name: string; assetType: string; inventoryAt: Date | null; sbomTool: string | null; tagIds: string[] }

function emptyPeriod(): PeriodNumbers {
  return {
    detected: 0, resolved: 0, resolvedWithDue: 0, resolvedOnTime: 0, onTimeRate: null,
    mttrCriticalDays: null, mttrHighDays: null, medianCriticalDays: null, medianHighDays: null, accepted: 0, ignoredOther: 0,
  }
}

/** The median of counts of values ([value, count], in any order), or null with none. */
export function medianOf(counts: [number, number][]): number | null {
  const sorted = [...counts].sort((a, b) => a[0] - b[0])
  const total = sorted.reduce((n, [, c]) => n + c, 0)
  if (total === 0) return null
  // The values at positions lower and upper (0-based) of the sorted list; the same one for an odd total.
  const valueAt = (position: number) => {
    let seen = 0
    for (const [value, c] of sorted) {
      seen += c
      if (position < seen) return value
    }
    return sorted[sorted.length - 1][0]
  }
  return (valueAt(Math.floor((total - 1) / 2)) + valueAt(Math.floor(total / 2))) / 2
}

/** Adds the flows of the scope's assets up; rates and means are taken over the sums. */
export function sumFlows(rows: Flows[]): PeriodNumbers {
  const p = emptyPeriod()
  let daysCritical = 0, nCritical = 0, daysHigh = 0, nHigh = 0
  const spreadCritical: [number, number][] = []
  const spreadHigh: [number, number][] = []
  for (const f of rows) {
    spreadCritical.push(...f.spreadCritical)
    spreadHigh.push(...f.spreadHigh)
    p.detected += f.detected
    p.resolved += f.resolved
    p.resolvedWithDue += f.resolvedWithDue
    p.resolvedOnTime += f.resolvedOnTime
    p.accepted += f.accepted
    p.ignoredOther += f.ignoredOther
    daysCritical += f.daysToResolveCritical
    nCritical += f.resolvedCritical
    daysHigh += f.daysToResolveHigh
    nHigh += f.resolvedHigh
  }
  p.onTimeRate = p.resolvedWithDue > 0 ? p.resolvedOnTime / p.resolvedWithDue : null
  p.mttrCriticalDays = nCritical > 0 ? daysCritical / nCritical : null
  p.mttrHighDays = nHigh > 0 ? daysHigh / nHigh : null
  const tenthsToDays = (tenths: number | null) => tenths == null ? null : tenths / 10
  p.medianCriticalDays = tenthsToDays(medianOf(spreadCritical))
  p.medianHighDays = tenthsToDays(medianOf(spreadHigh))
  return p
}

export function firstChange(plan: RemediationPlan | undefined): ChangeToMake | null {
  // Actions come most urgent first (KEV, then severity), as on the Remediation tab.
  const a: RemediationAction | undefined = plan?.actions[0]
  if (!a) return null
  // Every version it takes: "5.3.42 or later (spring-web: 6.0.0 or later)" for a Java release, and
  // "3.4.1 or later (4.0.0: 4.3.1 or later)" for copies on two release lines. The first alone would
  // not resolve them all, and "3.4.1 or later" would read as if the 4.0.0 copy were fine.
  const [first] = a.upgradeTo
  const others = splitReleaseTargets(a.upgradeTo)?.others
    ?? a.upgradeTo.filter((t) => t.version !== first.version).map((t) => ({ name: t.from, version: t.version }))
  const version = first
    ? `${first.version} or later${others.length > 0 ? ` (${others.map((o) => `${o.name}: ${o.version} or later`).join(", ")})` : ""}`
    : null
  return { kind: a.kind, target: a.target, version, alerts: a.alertIds.length, kev: a.kev }
}

async function loadPlans(assetIds: string[]): Promise<Map<string, RemediationPlan>> {
  const plans = new Map<string, RemediationPlan>()
  let next = 0
  const worker = async () => {
    while (next < assetIds.length) {
      const id = assetIds[next++]
      plans.set(id, await loadOpenPlan(id))
    }
  }
  await Promise.all(Array.from({ length: Math.min(PLAN_CONCURRENCY, assetIds.length) }, worker))
  return plans
}

/**
 * tagIds: the asset tags whose assets the report covers, an asset carrying any of them; every
 * asset when empty.
 */
export async function buildExecutiveReport(options: { period: ReportPeriod; tagIds: string[]; unit?: CountUnit; now?: Date }): Promise<ExecutiveReport> {
  const now = options.now ?? new Date()
  // What a finding is in this report (lib/count-unit.ts): an alert per binary package, the
  // default, or one per source package, version and vulnerability.
  const unit = options.unit ?? "binary"
  const period = options.period
  const previous = previousPeriod(period)
  const points = trendPoints(period, now)

  const [assetRows, tags, openRows, periodRows, previousRows, openCountRows, scanStatuses, refresh, noFixRead, maliciousRead, acceptedRead, slaSetting] = await Promise.all([
    prisma.asset.findMany({
      select: { id: true, name: true, assetType: true, inventoryAt: true, sbomTool: true, assetTags: { select: { tagId: true } } },
      orderBy: { name: "asc" },
    }),
    prisma.tag.findMany({ where: { type: "asset" }, select: { id: true, name: true, isDefault: true }, orderBy: { name: "asc" } }),
    openNow(now, OVERDUE_LONG_DAYS, unit),
    flows(period, unit),
    flows(previous, unit),
    openAt(points, AGED_DAYS, unit),
    getScanStatuses(),
    prisma.metadataRefreshRun.findFirst({ orderBy: { executedAt: "desc" }, select: { executedAt: true } }),
    noFixRisks(unit),
    maliciousOpen(),
    acceptedRisks(),
    prisma.setting.findUnique({ where: { key: "sla_config" } }),
  ])

  let slaConfig = DEFAULT_SLA_CONFIG
  if (slaSetting) {
    try {
      slaConfig = { ...DEFAULT_SLA_CONFIG, ...(JSON.parse(slaSetting.value) as Partial<SlaConfig>) }
    } catch {
      // Unreadable: the defaults, as everywhere else the SLA settings are read.
    }
  }
  const onTimeTarget = slaConfig.onTimeTargetPercent / 100

  const everyAsset: AssetInfo[] = assetRows.map((a) => ({ id: a.id, name: a.name, assetType: a.assetType, inventoryAt: a.inventoryAt, sbomTool: a.sbomTool, tagIds: a.assetTags.map((t) => t.tagId) }))

  // The assets covered: those carrying any chosen tag, or all of them. The reads above are
  // fleet-wide; every number and list below is taken from the covered assets' rows alone.
  const chosen = tags.filter((t) => options.tagIds.includes(t.id))
  const filtered = chosen.length > 0
  const assets = filtered ? everyAsset.filter((a) => chosen.some((t) => a.tagIds.includes(t.id))) : everyAsset
  const covered = new Set(assets.map((a) => a.id))
  const only = <T extends { assetId: string }>(rows: T[]) => filtered ? rows.filter((r) => covered.has(r.assetId)) : rows
  const open = only(openRows)
  const periodFlows = only(periodRows)
  const previousFlows = only(previousRows)
  const openCounts = only(openCountRows)
  const noFix = only(noFixRead)
  const malicious = only(maliciousRead)
  const accepted = only(acceptedRead)
  const nameOf = new Map(assets.map((a) => [a.id, a.name]))
  // The default tags that mark an asset in the lists, found by name: default tags cannot be renamed.
  const defaultTag = (name: string) => tags.find((t) => t.isDefault && t.name === name)
  const carrying = (tag: { id: string } | undefined) => new Set(tag ? assets.filter((a) => a.tagIds.includes(tag.id)).map((a) => a.id) : [])
  const internetTag = defaultTag(INTERNET_FACING_TAG)
  const missionTag = defaultTag(MISSION_CRITICAL_TAG)
  const internetIds = carrying(internetTag)
  const missionIds = carrying(missionTag)
  const ref = (assetId: string): AssetRef => ({
    assetId, assetName: nameOf.get(assetId) ?? assetId, internetFacing: internetIds.has(assetId), missionCritical: missionIds.has(assetId),
  })
  const openBy = new Map(open.map((o) => [o.assetId, o]))
  const plans = await loadPlans(open.map((o) => o.assetId))

  // Scopes: the assets covered, then each tag: the chosen ones, or every asset tag and the
  // assets with none.
  const tagScope = (t: { id: string; name: string }) =>
    ({ key: `tag:${t.id}`, kind: "tag" as const, label: t.name, assetIds: new Set(assets.filter((a) => a.tagIds.includes(t.id)).map((a) => a.id)) })
  const scopeDefs: { key: string; kind: ScopeKind; label: string; assetIds: Set<string> }[] = filtered
    ? [{ key: "all", kind: "all", label: "Selected assets", assetIds: covered }, ...chosen.map(tagScope)]
    : [
        { key: "all", kind: "all", label: "All assets", assetIds: covered },
        ...tags.map(tagScope),
        { key: "untagged", kind: "untagged", label: "No tag", assetIds: new Set(assets.filter((a) => a.tagIds.length === 0).map((a) => a.id)) },
      ]

  const scopes: ScopeNumbers[] = scopeDefs.map(({ key, kind, label, assetIds }) => {
    const inScope = <T extends { assetId: string }>(rows: T[]) => rows.filter((r) => assetIds.has(r.assetId))
    const o = inScope(open)
    const sum = (pick: (r: OpenNow) => number) => o.reduce((n, r) => n + pick(r), 0)
    const fixes = { changes: 0, alerts: 0, kevChanges: 0, kevAlerts: 0 }
    for (const id of assetIds) {
      for (const a of plans.get(id)?.actions ?? []) {
        fixes.changes++
        fixes.alerts += unit === "source" ? a.findings : a.alertIds.length
        if (a.kev > 0) fixes.kevChanges++
        fixes.kevAlerts += unit === "source" ? a.kevFindings : a.kev
      }
    }
    const trend = points.map(() => 0)
    const trendOverdue = points.map(() => 0)
    const trendAged = points.map(() => 0)
    for (const c of inScope(openCounts)) {
      trend[c.point] += c.open
      trendOverdue[c.point] += c.overdue
      trendAged[c.point] += c.aged
    }
    const numbers: Omit<ScopeNumbers, "status"> = {
      key, kind, label,
      assets: assetIds.size,
      open: {
        alerts: sum((r) => r.alerts), kev: sum((r) => r.kev), critical: sum((r) => r.critical),
        malicious: sum((r) => r.malicious), overdue: sum((r) => r.overdue), kevOverdue: sum((r) => r.kevOverdue),
        overdueLong: sum((r) => r.overdueLong), nextUpgrade: sum((r) => r.nextUpgrade),
      },
      fixes,
      noFix: { alerts: sum((r) => r.noFix), kev: sum((r) => r.noFixKev), critical: sum((r) => r.noFixCritical) },
      period: sumFlows(inScope(periodFlows)),
      previous: sumFlows(inScope(previousFlows)),
      trend, trendOverdue, trendAged,
    }
    return { ...numbers, status: judge(numbers, onTimeTarget) }
  })

  // Decisions: no fix for something exploited or Critical, long overdue, scan gaps, malware.
  const byRisk = <T extends { kev: number; critical: number; alerts: number }>(a: T, b: T) =>
    b.kev - a.kev || b.critical - a.critical || b.alerts - a.alerts
  // No fix: one row per package and vendor status, since what to do about it (isolate, mitigate,
  // accept) is decided once for the package, however many assets carry it.
  const noFixGroups = new Map<string, { target: string; fixStatus: string | null; assets: AssetRef[]; alerts: number; kev: number; critical: number }>()
  for (const r of noFix) {
    const key = `${r.target}\u0000${r.fixStatus ?? ""}`
    let g = noFixGroups.get(key)
    if (!g) {
      g = { target: r.target, fixStatus: r.fixStatus, assets: [], alerts: 0, kev: 0, critical: 0 }
      noFixGroups.set(key, g)
    }
    // noFixRisks gives one row per asset, package and vendor status.
    g.assets.push(ref(r.assetId))
    g.alerts += r.alerts
    g.kev += r.kev
    g.critical += r.critical
  }
  const importance = (a: AssetRef) => (a.missionCritical ? 0 : a.internetFacing ? 1 : 2)
  const noFixRows = [...noFixGroups.values()]
    .map(({ assets: carriers, ...g }) => ({
      ...g,
      assetCount: carriers.length,
      assets: carriers.sort((a, b) => importance(a) - importance(b) || a.assetName.localeCompare(b.assetName)).slice(0, NO_FIX_ASSETS),
    }))
    .sort(byRisk)
  const overdueRows = open
    .filter((o) => o.overdueLong > 0)
    .map((o) => ({ ...ref(o.assetId), alerts: o.overdueLong, oldestDue: o.oldestDue }))
    .sort((a, b) => b.alerts - a.alerts)
  const staleBefore = new Date(now.getTime() - SCAN_STALE_DAYS * DAY_MS)
  const gapRows = assets.flatMap((a) => {
    const status = scanStatuses.get(a.id)
    const lastScanAt = status?.lastSuccessAt ?? null
    const lastScanFailed = status?.lastAttempt?.failed ?? false
    // Only what was collected (an SBOM) goes stale: a product added by hand has no such time, and an
    // image does not change once it is built. An unknown time is listed, or an asset nobody
    // imports any more would never be.
    const collected = a.sbomTool != null || a.inventoryAt != null
    const inventoryStale = collected && a.assetType !== "docker_image" && (a.inventoryAt == null || a.inventoryAt < staleBefore)
    const scanStale = lastScanAt == null || lastScanAt < staleBefore
    return inventoryStale || scanStale || lastScanFailed
      ? [{ ...ref(a.id), collected, inventoryAt: a.inventoryAt, lastScanAt, lastScanFailed }]
      : []
  })

  const assetSummary = (assetId: string): AssetSummary => {
    const o = openBy.get(assetId)
    const plan = plans.get(assetId)
    return { ...ref(assetId), kev: o?.kev ?? 0, critical: o?.critical ?? 0, alerts: o?.alerts ?? 0, changes: plan?.actions.length ?? 0, firstChange: firstChange(plan) }
  }
  // Internet facing and mission critical: the assets carrying each default tag. A mission
  // critical asset that is also internet facing comes first in its list.
  const taggedAssets = (tag: { id: string } | undefined, ids: Set<string>, order: (a: AssetSummary, b: AssetSummary) => number): TaggedAssets => {
    const rows = [...ids].map(assetSummary).filter((r) => r.kev > 0 || r.critical > 0).sort(order)
    return {
      tagFound: tag != null,
      assets: ids.size,
      kev: rows.reduce((n, r) => n + r.kev, 0),
      critical: rows.reduce((n, r) => n + r.critical, 0),
      rows: rows.slice(0, LIST_LIMIT),
    }
  }

  // Accepted risks, one row per asset and package.
  const acceptedGroups = new Map<string, ExecutiveReport["acceptedRisks"]["rows"][number]>()
  // By source package, the findings already counted in each group, overall and as KEV or Critical
  // (a finding is either when any of its alerts is).
  const acceptedSeen = new Map<string, { all: Set<string>; kev: Set<string>; critical: Set<string> }>()
  for (const r of accepted) {
    const target = r.sourcePackage ?? r.packageName
    const key = `${r.assetId}\u0000${target}`
    let g = acceptedGroups.get(key)
    if (!g) {
      g = { ...ref(r.assetId), target, alerts: 0, kev: 0, critical: 0, acceptedAt: null, acceptedBy: null, reason: null }
      acceptedGroups.set(key, g)
    }
    const seen = acceptedSeen.get(key) ?? { all: new Set<string>(), kev: new Set<string>(), critical: new Set<string>() }
    acceptedSeen.set(key, seen)
    // By binary package every alert is its own.
    const finding = unit === "source" && r.findingKey ? r.findingKey : `alert:${seen.all.size}`
    const once = (set: Set<string>) => (set.has(finding) ? 0 : (set.add(finding), 1))
    g.alerts += once(seen.all)
    if (r.isKev) g.kev += once(seen.kev)
    if (r.critical) g.critical += once(seen.critical)
    if (r.acceptedAt && (!g.acceptedAt || r.acceptedAt > g.acceptedAt)) {
      g.acceptedAt = r.acceptedAt
      g.acceptedBy = r.acceptedBy
      g.reason = r.reason
    }
  }
  const acceptedRows = [...acceptedGroups.values()].sort(byRisk)

  const topAssets = open
    .map((o) => assetSummary(o.assetId))
    .sort(byRisk)
    .slice(0, TOP_ASSETS)

  return {
    generatedAt: now,
    unit,
    period,
    previousPeriod: previous,
    trendPoints: points,
    lastMetadataRefresh: refresh?.executedAt ?? null,
    onTimeTarget,
    slaMode: slaConfig.mode,
    tags: chosen.map((t) => ({ id: t.id, name: t.name })),
    scopes,
    decisions: {
      noFix: { total: noFixRows.length, rows: noFixRows.slice(0, LIST_LIMIT) },
      longOverdue: { total: overdueRows.length, rows: overdueRows.slice(0, LIST_LIMIT) },
      scanGaps: { total: gapRows.length, rows: gapRows.slice(0, LIST_LIMIT) },
      malicious: { total: malicious.length, rows: malicious.slice(0, LIST_LIMIT).map((m) => ({ ...ref(m.assetId), ...m })) },
    },
    internetFacing: taggedAssets(internetTag, internetIds, byRisk),
    missionCritical: taggedAssets(missionTag, missionIds, (a, b) => Number(b.internetFacing) - Number(a.internetFacing) || byRisk(a, b)),
    acceptedRisks: { total: acceptedRows.length, rows: acceptedRows.slice(0, LIST_LIMIT) },
    topAssets,
  }
}

/**
 * The dashboard's counts, computed by the database. The page used to read every open
 * alert (and every resolved one, for the time to resolve) and count them here: with
 * 1.7 million alerts that took 14 s and pushed the app to its 2 GB heap. These give the
 * same numbers from GROUP BY and COUNT, on the stored severity tier (Alert.severityTier,
 * which the database derives with getAlertSeverityTier's rule).
 */
import { Prisma } from "@prisma/client"
import { prisma } from "@/lib/db"
import type { CountUnit } from "@/lib/count-unit"
import { NOT_A_FIX_REASONS } from "@/lib/scan-resolve"
import { emptySeverityCounts, type SeverityCounts, type SeverityTier } from "@/lib/severity"

const TIERS: SeverityTier[] = ["critical", "high", "medium", "low", "na"]
const ACTIVE = { status: { in: ["open", "in_progress"] } } satisfies Prisma.AlertWhereInput

function asTier(value: string | null): SeverityTier {
  return (TIERS as string[]).includes(value ?? "") ? (value as SeverityTier) : "na"
}

// ── Counting by source package (lib/count-unit.ts) ───────────────────────────
//
// A finding is the alerts of one asset that share a source package, its version and a
// vulnerability (Alert.findingKey): the binary packages built from one source, all reporting
// one CVE. Its members share the vulnerability, so its tier is the most severe of theirs and
// one KEV member makes it KEV. It is active while any member is open or in progress, and
// resolved once every member is; it was detected when its first member was, resolved when its
// last one was, and remediated if any member was resolved as a fix (not for a reason in
// NOT_A_FIX_REASONS).

const TIER_RANK = Prisma.sql`CASE a."severityTier" WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`
const RANK_TIER: SeverityTier[] = ["critical", "high", "medium", "low", "na"]

type FindingFilter = { assetIds?: string[]; detectedSince?: Date }

/** Active findings, one row each. */
function activeFindings(filter: FindingFilter = {}): Prisma.Sql {
  const assets = filter.assetIds ? Prisma.sql`AND a."assetId" = ANY(${filter.assetIds})` : Prisma.empty
  const since = filter.detectedSince ? Prisma.sql`HAVING min(a."detectedAt") >= ${filter.detectedSince}` : Prisma.empty
  return Prisma.sql`
    SELECT a."findingKey" AS k, min(a."assetId") AS "assetId", min(${TIER_RANK}) AS rank, bool_or(a."isKev") AS kev,
           bool_or(a.status = 'open') AS "anyOpen", min(a."dueDate") AS due,
           min(COALESCE(a."sourcePackage", a."packageName")) AS source
    FROM "Alert" a
    WHERE a.status IN ('open', 'in_progress') ${assets}
    GROUP BY a."findingKey" ${since}`
}

async function findingSeverityCounts(filter: FindingFilter = {}): Promise<SeverityCounts> {
  const rows = await prisma.$queryRaw<{ rank: number; n: bigint }[]>`
    SELECT rank, count(*) AS n FROM (${activeFindings(filter)}) f GROUP BY rank`
  const counts = emptySeverityCounts()
  for (const r of rows) counts[RANK_TIER[r.rank] ?? "na"] += Number(r.n)
  return counts
}

async function findingSeverityByAsset(filter: FindingFilter = {}): Promise<Map<string, SeverityCounts>> {
  const rows = await prisma.$queryRaw<{ assetId: string; rank: number; n: bigint }[]>`
    SELECT "assetId", rank, count(*) AS n FROM (${activeFindings(filter)}) f GROUP BY "assetId", rank`
  const byAsset = new Map<string, SeverityCounts>()
  for (const r of rows) {
    const counts = byAsset.get(r.assetId) ?? emptySeverityCounts()
    counts[RANK_TIER[r.rank] ?? "na"] += Number(r.n)
    byAsset.set(r.assetId, counts)
  }
  return byAsset
}

/** The packages with the most active alerts: binary packages, or source packages by finding. */
export async function topPackages(unit: CountUnit, top = 10): Promise<{ name: string; count: number }[]> {
  if (unit === "binary") {
    // count(*), not count(id): id is not in Alert_counts_idx, and counting it would read the table.
    const groups = await prisma.alert.groupBy({
      by: ["packageName"], _count: { _all: true }, where: ACTIVE, orderBy: { _count: { packageName: "desc" } }, take: top,
    })
    return groups.map((g) => ({ name: g.packageName, count: g._count._all }))
  }
  const rows = await prisma.$queryRaw<{ source: string; n: bigint }[]>`
    SELECT source, count(*) AS n FROM (${activeFindings()}) f GROUP BY source ORDER BY n DESC, source LIMIT ${top}`
  return rows.map((r) => ({ name: r.source, count: Number(r.n) }))
}

/** Active KEV alerts (or findings) per asset. */
export async function activeKevByAsset(unit: CountUnit, assetIds: string[]): Promise<Map<string, number>> {
  if (unit === "binary") {
    const groups = await prisma.alert.groupBy({ by: ["assetId"], _count: { _all: true }, where: { assetId: { in: assetIds }, ...ACTIVE, isKev: true } })
    return new Map(groups.map((g) => [g.assetId, g._count._all]))
  }
  const rows = await prisma.$queryRaw<{ assetId: string; n: bigint }[]>`
    SELECT "assetId", count(*) AS n FROM (${activeFindings({ assetIds })}) f WHERE kev GROUP BY "assetId"`
  return new Map(rows.map((r) => [r.assetId, Number(r.n)]))
}

/** Active alerts (or findings) per asset and tier for the given assets, optionally only those detected since a time. */
export async function activeSeverityForAssets(unit: CountUnit, assetIds: string[], detectedSince?: Date): Promise<Map<string, SeverityCounts>> {
  if (unit === "source") return findingSeverityByAsset({ assetIds, detectedSince })
  const groups = await prisma.alert.groupBy({
    by: ["assetId", "severityTier"], _count: { _all: true },
    where: { assetId: { in: assetIds }, ...ACTIVE, ...(detectedSince && { detectedAt: { gte: detectedSince } }) },
  })
  const byAsset = new Map<string, SeverityCounts>()
  for (const g of groups) {
    const counts = byAsset.get(g.assetId) ?? emptySeverityCounts()
    counts[asTier(g.severityTier)] += g._count._all
    byAsset.set(g.assetId, counts)
  }
  return byAsset
}

/** Open alerts (or findings) per asset and tier, for every asset that has any. */
export async function activeSeverityByAsset(unit: CountUnit = "binary"): Promise<Map<string, SeverityCounts>> {
  if (unit === "source") return findingSeverityByAsset()
  const groups = await prisma.alert.groupBy({ by: ["assetId", "severityTier"], where: ACTIVE, _count: { _all: true } })
  const byAsset = new Map<string, SeverityCounts>()
  for (const g of groups) {
    const counts = byAsset.get(g.assetId) ?? emptySeverityCounts()
    counts[asTier(g.severityTier)] += g._count._all
    byAsset.set(g.assetId, counts)
  }
  return byAsset
}

export type AssetSeverityRow = SeverityCounts & { name: string }

/**
 * Open alerts per asset and tier: the ten assets with the most, the tiers over all assets
 * (the same alerts, so the Critical card and the chart agree), and every asset's counts.
 */
export async function activeAlertsByAsset(top = 10, unit: CountUnit = "binary"): Promise<{ topAssets: AssetSeverityRow[]; overall: SeverityCounts; byAsset: Map<string, SeverityCounts> }> {
  const byAsset = await activeSeverityByAsset(unit)
  const overall = emptySeverityCounts()
  for (const counts of byAsset.values()) for (const t of TIERS) overall[t] += counts[t]
  const total = (c: SeverityCounts) => c.critical + c.high + c.medium + c.low + c.na
  const ranked = [...byAsset].sort((a, b) => total(b[1]) - total(a[1])).slice(0, top)
  const assets = await prisma.asset.findMany({ where: { id: { in: ranked.map(([id]) => id) } }, select: { id: true, name: true, hostname: true } })
  const label = new Map(assets.map((a) => [a.id, a.name || a.hostname]))
  return { topAssets: ranked.map(([id, c]) => ({ name: label.get(id) ?? "", ...c })), overall, byAsset }
}

/** The last group is the alerts with no due date: "Upgrade" (at the next one) when the SLA settings are on BOD 26-04, whose timelines leave no other reason for one. */
export type SlaStatusLabel = "Overdue" | "Urgent" | "Warning" | "OK" | "Unscored" | "Upgrade"
const SLA_LABELS: SlaStatusLabel[] = ["Overdue", "Urgent", "Warning", "OK", "Unscored"]

export type MttrTierLabel = "Critical" | "High" | "Medium" | "Low" | "N/A"
const MTTR_LABEL: Record<SeverityTier, MttrTierLabel> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", na: "N/A" }

const STATUS_ORDER = ["open", "in_progress", "ignored", "resolved"]

export type DashboardSummary = {
  /** Every alert (or finding), the open ones, and the active KEV ones. */
  totals: { total: number; open: number; kev: number }
  /** Every alert (or finding) per status; a finding takes its most active member's status. */
  statusBreakdown: { status: string; count: number }[]
  /** Active alerts per SLA status (lib/sla.ts getSlaStatus) and tier, at `now`. A finding is due when its first active member is. */
  sla: (SeverityCounts & { status: SlaStatusLabel })[]
  /** Detected in each week that starts on one of `starts`, whatever their status now. */
  openedPerWeek: number[]
  /** Remediated in each of those weeks: not closed by a scan for a reason in NOT_A_FIX_REASONS. */
  resolvedPerWeek: number[]
  /** Remediated alerts per tier, with the average days from detection to resolution. */
  mttr: { tier: MttrTierLabel; avgDays: number; count: number }[]
}

// One group of the summary: the alerts (or findings) that share every value below.
type SummaryRow = {
  status: string | null
  rank: number
  activeRank: number | null
  open: boolean
  kev: boolean
  sla: number | null
  dw: number
  rw: number | null
  n: bigint
  mttrN: bigint
  mttrDays: number | null
}

/**
 * The dashboard's counts in one pass over the alerts: totals, statuses, SLA, weekly trends
 * and time to resolve. Each used to be its own query (about 25 in all), each reading the whole
 * table; one GROUP BY over the columns they need gives all of them, from Alert_counts_idx
 * (or, by source package, Alert_findingKey_counts_idx) alone.
 *
 * Weeks start on `starts`; the last ends seven days after it. SLA buckets are
 * getSlaStatus's: Overdue before `now`, Urgent within 24 hours, Warning within 7 days.
 */
export async function dashboardSummary(unit: CountUnit, starts: Date[], now: Date = new Date()): Promise<DashboardSummary> {
  const hour24 = new Date(now.getTime() + 24 * 60 * 60 * 1000)
  const day7 = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000)
  const bounds = starts.length > 0 ? [...starts, new Date(starts[starts.length - 1].getTime() + 7 * 24 * 60 * 60 * 1000)] : []
  // width_bucket: 1 for the first week, starts.length for the last, 0 before, more after.
  const week = (at: Prisma.Sql) => Prisma.sql`width_bucket(${at}, ${bounds}::timestamp[])`
  const slaBucket = (due: Prisma.Sql) => Prisma.sql`CASE WHEN ${due} IS NULL THEN 4 WHEN ${due} < ${now} THEN 0 WHEN ${due} < ${hour24} THEN 1 WHEN ${due} < ${day7} THEN 2 ELSE 3 END`
  const fix = Prisma.sql`(a."resolveReason" IS NULL OR a."resolveReason" <> ALL(${NOT_A_FIX_REASONS}))`
  const active = Prisma.sql`a.status IN ('open', 'in_progress')`

  const rows = unit === "binary"
    ? await prisma.$queryRaw<SummaryRow[]>`
        SELECT a.status, ${TIER_RANK} AS rank, ${TIER_RANK} AS "activeRank", a.status = 'open' AS open,
               (a."isKev" AND ${active}) AS kev,
               CASE WHEN ${active} THEN ${slaBucket(Prisma.sql`a."dueDate"`)} END AS sla,
               ${week(Prisma.sql`a."detectedAt"`)} AS dw,
               CASE WHEN ${fix} THEN ${week(Prisma.sql`a."resolvedAt"`)} END AS rw,
               count(*) AS n,
               count(*) FILTER (WHERE a.status = 'resolved' AND a."resolvedAt" IS NOT NULL AND ${fix}) AS "mttrN",
               (sum(EXTRACT(EPOCH FROM (a."resolvedAt" - a."detectedAt"))) FILTER (WHERE a.status = 'resolved' AND a."resolvedAt" IS NOT NULL AND ${fix}) / 86400.0)::float8 AS "mttrDays"
        FROM "Alert" a
        GROUP BY 1, 2, 3, 4, 5, 6, 7, 8`
    : await prisma.$queryRaw<SummaryRow[]>`
        WITH f AS (
          SELECT (ARRAY['open', 'in_progress', 'ignored', 'resolved'])[min(CASE a.status WHEN 'open' THEN 1 WHEN 'in_progress' THEN 2 WHEN 'ignored' THEN 3 WHEN 'resolved' THEN 4 ELSE 5 END)] AS status,
                 min(${TIER_RANK}) AS rank, min(${TIER_RANK}) FILTER (WHERE ${active}) AS "activeRank",
                 bool_or(${active}) AS active, bool_or(a.status = 'open') AS open, bool_or(a."isKev" AND ${active}) AS kev,
                 min(a."dueDate") FILTER (WHERE ${active}) AS due,
                 min(a."detectedAt") AS detected, max(a."resolvedAt") AS resolved,
                 bool_and(a.status = 'resolved') AND bool_or(a.status = 'resolved' AND ${fix}) AS remediated
          FROM "Alert" a
          GROUP BY a."findingKey")
        SELECT status, rank, "activeRank", open, kev,
               CASE WHEN active THEN ${slaBucket(Prisma.sql`due`)} END AS sla,
               ${week(Prisma.sql`detected`)} AS dw,
               CASE WHEN remediated THEN ${week(Prisma.sql`resolved`)} END AS rw,
               count(*) AS n,
               count(*) FILTER (WHERE remediated AND resolved IS NOT NULL) AS "mttrN",
               (sum(EXTRACT(EPOCH FROM (resolved - detected))) FILTER (WHERE remediated AND resolved IS NOT NULL) / 86400.0)::float8 AS "mttrDays"
        FROM f
        GROUP BY 1, 2, 3, 4, 5, 6, 7, 8`

  const totals = { total: 0, open: 0, kev: 0 }
  const byStatus = new Map<string, number>()
  const sla = SLA_LABELS.map(() => emptySeverityCounts())
  const openedPerWeek = starts.map(() => 0)
  const resolvedPerWeek = starts.map(() => 0)
  const mttr = new Map<SeverityTier, { count: number; days: number }>()
  for (const r of rows) {
    const n = Number(r.n)
    totals.total += n
    if (r.open) totals.open += n
    if (r.kev) totals.kev += n
    if (r.status) byStatus.set(r.status, (byStatus.get(r.status) ?? 0) + n)
    if (r.sla != null) sla[r.sla][RANK_TIER[r.activeRank ?? 4] ?? "na"] += n
    if (r.dw >= 1 && r.dw <= starts.length) openedPerWeek[r.dw - 1] += n
    if (r.rw != null && r.rw >= 1 && r.rw <= starts.length) resolvedPerWeek[r.rw - 1] += n
    const mttrN = Number(r.mttrN)
    if (mttrN > 0) {
      const tier = RANK_TIER[r.rank] ?? "na"
      const prev = mttr.get(tier) ?? { count: 0, days: 0 }
      mttr.set(tier, { count: prev.count + mttrN, days: prev.days + (r.mttrDays ?? 0) })
    }
  }
  const statuses = [...STATUS_ORDER.filter((s) => byStatus.has(s)), ...[...byStatus.keys()].filter((s) => !STATUS_ORDER.includes(s))]
  return {
    totals,
    statusBreakdown: statuses.map((status) => ({ status, count: byStatus.get(status)! })),
    sla: SLA_LABELS.map((status, i) => ({ status, ...sla[i] })),
    openedPerWeek,
    resolvedPerWeek,
    mttr: TIERS.map((t) => {
      const v = mttr.get(t)
      return { tier: MTTR_LABEL[t], avgDays: v && v.count > 0 ? v.days / v.count : 0, count: v?.count ?? 0 }
    }),
  }
}

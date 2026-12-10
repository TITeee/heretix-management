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

/** Every finding, whatever its status, one row each. */
const ALL_FINDINGS = Prisma.sql`
  SELECT a."findingKey" AS k, min(${TIER_RANK}) AS rank,
         min(CASE a.status WHEN 'open' THEN 0 WHEN 'in_progress' THEN 1 WHEN 'ignored' THEN 2 WHEN 'resolved' THEN 3 ELSE 4 END) AS "statusRank",
         min(a."detectedAt") AS detected, max(a."resolvedAt") AS resolved, bool_and(a.status = 'resolved') AS "allResolved",
         bool_or(a.status = 'resolved' AND (a."resolveReason" IS NULL OR a."resolveReason" <> ALL(${NOT_A_FIX_REASONS}))) AS remediated
  FROM "Alert" a
  GROUP BY a."findingKey"`

const STATUS_BY_RANK = ["open", "in_progress", "ignored", "resolved"]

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

/** The headline counts: every alert (or finding), the open ones, and the active KEV ones. */
export async function alertTotals(unit: CountUnit): Promise<{ total: number; open: number; kev: number }> {
  if (unit === "binary") {
    const [total, open, kev] = await Promise.all([
      prisma.alert.count(),
      prisma.alert.count({ where: { status: "open" } }),
      prisma.alert.count({ where: { isKev: true, ...ACTIVE } }),
    ])
    return { total, open, kev }
  }
  const [[all], [active]] = await Promise.all([
    prisma.$queryRaw<{ total: bigint }[]>`SELECT count(DISTINCT "findingKey") AS total FROM "Alert"`,
    prisma.$queryRaw<{ open: bigint; kev: bigint }[]>`
      SELECT count(*) FILTER (WHERE "anyOpen") AS open, count(*) FILTER (WHERE kev) AS kev FROM (${activeFindings()}) f`,
  ])
  return { total: Number(all.total), open: Number(active.open), kev: Number(active.kev) }
}

/** Every alert (or finding) per status; a finding takes its most active member's status. */
export async function statusBreakdown(unit: CountUnit): Promise<{ status: string; count: number }[]> {
  if (unit === "binary") {
    const groups = await prisma.alert.groupBy({ by: ["status"], _count: { id: true } })
    return groups.map((g) => ({ status: g.status, count: (g._count as { id: number }).id }))
  }
  const rows = await prisma.$queryRaw<{ statusRank: number; n: bigint }[]>`
    SELECT "statusRank", count(*) AS n FROM (${ALL_FINDINGS}) f GROUP BY "statusRank"`
  return rows.filter((r) => STATUS_BY_RANK[r.statusRank]).map((r) => ({ status: STATUS_BY_RANK[r.statusRank], count: Number(r.n) }))
}

/** The packages with the most active alerts: binary packages, or source packages by finding. */
export async function topPackages(unit: CountUnit, top = 10): Promise<{ name: string; count: number }[]> {
  if (unit === "binary") {
    const groups = await prisma.alert.groupBy({
      by: ["packageName"], _count: { id: true }, where: ACTIVE, orderBy: { _count: { id: "desc" } }, take: top,
    })
    return groups.map((g) => ({ name: g.packageName, count: g._count.id }))
  }
  const rows = await prisma.$queryRaw<{ source: string; n: bigint }[]>`
    SELECT source, count(*) AS n FROM (${activeFindings()}) f GROUP BY source ORDER BY n DESC, source LIMIT ${top}`
  return rows.map((r) => ({ name: r.source, count: Number(r.n) }))
}

/** Active KEV alerts (or findings) per asset. */
export async function activeKevByAsset(unit: CountUnit, assetIds: string[]): Promise<Map<string, number>> {
  if (unit === "binary") {
    const groups = await prisma.alert.groupBy({ by: ["assetId"], _count: { id: true }, where: { assetId: { in: assetIds }, ...ACTIVE, isKev: true } })
    return new Map(groups.map((g) => [g.assetId, (g._count as { id: number }).id]))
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

/** Open and in-progress alerts (or findings) per severity tier, on the given assets or all. */
export async function activeSeverityCountsFor(unit: CountUnit, assetIds?: string[]): Promise<SeverityCounts> {
  if (unit === "source") return findingSeverityCounts({ assetIds })
  return activeSeverityCounts(assetIds ? { assetId: { in: assetIds } } : {})
}

/** Open and in-progress alerts per severity tier, among those `where` selects. */
export async function activeSeverityCounts(where: Prisma.AlertWhereInput = {}): Promise<SeverityCounts> {
  const groups = await prisma.alert.groupBy({ by: ["severityTier"], where: { AND: [ACTIVE, where] }, _count: { _all: true } })
  const counts = emptySeverityCounts()
  for (const g of groups) counts[asTier(g.severityTier)] += g._count._all
  return counts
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
 * Open alerts per asset and tier: the ten assets with the most, and the tiers over all
 * assets (the same alerts, so the Critical card and the chart agree).
 */
export async function activeAlertsByAsset(top = 10, unit: CountUnit = "binary"): Promise<{ topAssets: AssetSeverityRow[]; overall: SeverityCounts }> {
  const byAsset = await activeSeverityByAsset(unit)
  const overall = emptySeverityCounts()
  for (const counts of byAsset.values()) for (const t of TIERS) overall[t] += counts[t]
  const total = (c: SeverityCounts) => c.critical + c.high + c.medium + c.low + c.na
  const ranked = [...byAsset].sort((a, b) => total(b[1]) - total(a[1])).slice(0, top)
  const assets = await prisma.asset.findMany({ where: { id: { in: ranked.map(([id]) => id) } }, select: { id: true, name: true, hostname: true } })
  const label = new Map(assets.map((a) => [a.id, a.name || a.hostname]))
  return { topAssets: ranked.map(([id, c]) => ({ name: label.get(id) ?? "", ...c })), overall }
}

/**
 * How many alerts have `field` in each week that starts on one of `starts` (local Mondays).
 * Resolved counts only what was remediated: not an alert the scan closed for another reason
 * (NOT_A_FIX_REASONS).
 */
export async function weeklyCounts(field: "detectedAt" | "resolvedAt", starts: Date[], unit: CountUnit = "binary"): Promise<number[]> {
  const weeks = starts.map((start, i) => {
    const end = new Date(start)
    end.setDate(end.getDate() + 7)
    return { start, upTo: starts[i + 1] ?? end }
  })
  if (unit === "source") {
    // A finding is detected with its first member and resolved with its last; every week in
    // one pass over the findings, which takes as long as one week's count would.
    const at = field === "detectedAt" ? Prisma.sql`f.detected` : Prisma.sql`f.resolved`
    const resolvedOnly = field === "resolvedAt" ? Prisma.sql`AND f."allResolved" AND f.remediated` : Prisma.empty
    const rows = await prisma.$queryRaw<{ i: bigint; n: bigint }[]>`
      SELECT w.i, count(f.k) AS n
      FROM unnest(${weeks.map((w) => w.start)}::timestamp[], ${weeks.map((w) => w.upTo)}::timestamp[]) WITH ORDINALITY AS w(start, "upTo", i)
      LEFT JOIN (${ALL_FINDINGS}) f ON ${at} >= w.start AND ${at} < w."upTo" ${resolvedOnly}
      GROUP BY w.i`
    const byWeek = new Map(rows.map((r) => [Number(r.i), Number(r.n)]))
    return weeks.map((_, i) => byWeek.get(i + 1) ?? 0)
  }
  return Promise.all(weeks.map(({ start, upTo }) =>
    prisma.alert.count({
      where: {
        [field]: { gte: start, lt: upTo },
        ...(field === "resolvedAt" && { OR: [{ resolveReason: null }, { resolveReason: { notIn: NOT_A_FIX_REASONS } }] }),
      },
    })))
}

export type SlaStatusLabel = "Overdue" | "Urgent" | "Warning" | "OK" | "Unscored"

/** Open alerts per SLA status (lib/sla.ts getSlaStatus) and tier, at `now`. */
export async function activeSlaCounts(now: Date = new Date(), unit: CountUnit = "binary"): Promise<(SeverityCounts & { status: SlaStatusLabel })[]> {
  const hour24 = new Date(now.getTime() + 24 * 60 * 60 * 1000)
  const day7 = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000)
  if (unit === "source") {
    // A finding is due when its first member is.
    const rows = await prisma.$queryRaw<{ status: SlaStatusLabel; rank: number; n: bigint }[]>`
      SELECT CASE WHEN due IS NULL THEN 'Unscored' WHEN due < ${now} THEN 'Overdue' WHEN due < ${hour24} THEN 'Urgent'
                  WHEN due < ${day7} THEN 'Warning' ELSE 'OK' END AS status, rank, count(*) AS n
      FROM (${activeFindings()}) f GROUP BY 1, 2`
    const labels: SlaStatusLabel[] = ["Overdue", "Urgent", "Warning", "OK", "Unscored"]
    return labels.map((status) => {
      const counts = emptySeverityCounts()
      for (const r of rows) if (r.status === status) counts[RANK_TIER[r.rank] ?? "na"] += Number(r.n)
      return { status, ...counts }
    })
  }
  const ranges: [SlaStatusLabel, Prisma.AlertWhereInput][] = [
    ["Overdue", { dueDate: { lt: now } }],
    ["Urgent", { dueDate: { gte: now, lt: hour24 } }],
    ["Warning", { dueDate: { gte: hour24, lt: day7 } }],
    ["OK", { dueDate: { gte: day7 } }],
    ["Unscored", { dueDate: null }],
  ]
  return Promise.all(ranges.map(async ([status, where]) => ({ status, ...(await activeSeverityCounts(where)) })))
}

export type MttrTierLabel = "Critical" | "High" | "Medium" | "Low" | "N/A"
const MTTR_LABEL: Record<SeverityTier, MttrTierLabel> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", na: "N/A" }

/** Remediated alerts per tier (NOT_A_FIX_REASONS are left out), with the average days from detection to resolution. */
export async function mttrByTier(unit: CountUnit = "binary"): Promise<{ tier: MttrTierLabel; avgDays: number; count: number }[]> {
  const rows = unit === "source"
    ? (await prisma.$queryRaw<{ rank: number; count: bigint; avgDays: number | null }[]>`
        SELECT rank, count(*) AS count, avg(EXTRACT(EPOCH FROM (resolved - detected)) / 86400.0)::float8 AS "avgDays"
        FROM (${ALL_FINDINGS}) f
        WHERE "allResolved" AND remediated AND resolved IS NOT NULL
        GROUP BY rank`).map((r) => ({ tier: RANK_TIER[r.rank] ?? "na", count: r.count, avgDays: r.avgDays }))
    : await prisma.$queryRaw<{ tier: string | null; count: bigint; avgDays: number | null }[]>`
    SELECT "severityTier" AS tier, count(*) AS count,
           avg(EXTRACT(EPOCH FROM ("resolvedAt" - "detectedAt")) / 86400.0)::float8 AS "avgDays"
    FROM "Alert"
    WHERE status = 'resolved' AND "resolvedAt" IS NOT NULL
      AND ("resolveReason" IS NULL OR "resolveReason" <> ALL(${NOT_A_FIX_REASONS}))
    GROUP BY "severityTier"`
  const byTier = new Map<SeverityTier, { count: number; sum: number }>()
  for (const r of rows) {
    const t = asTier(r.tier)
    const prev = byTier.get(t) ?? { count: 0, sum: 0 }
    const n = Number(r.count)
    byTier.set(t, { count: prev.count + n, sum: prev.sum + (r.avgDays ?? 0) * n })
  }
  return TIERS.map((t) => {
    const v = byTier.get(t)
    return { tier: MTTR_LABEL[t], avgDays: v && v.count > 0 ? v.sum / v.count : 0, count: v?.count ?? 0 }
  })
}

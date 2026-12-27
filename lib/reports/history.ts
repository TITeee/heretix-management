import { Prisma } from "@prisma/client"
import { prisma } from "@/lib/db"
import type { CountUnit } from "@/lib/count-unit"
import { NOT_A_FIX_REASONS } from "@/lib/scan-resolve"
import { IGNORE_REASONS } from "@/lib/vex"
import type { ReportPeriod } from "./period"

/**
 * What a report counts, read per asset in SQL so that a fleet with hundreds of thousands of
 * alerts is never loaded into memory. Each function returns one row per asset that has
 * something to count; the report adds the rows up for each tag.
 *
 * A status change is read from the alert's events (status_changed, vex_imported), not from the
 * alert's columns: reopening an alert clears resolvedAt, so the columns only say what is true now.
 */

const DAY_MS = 24 * 60 * 60 * 1000
const STATUS_EVENTS = ["status_changed", "vex_imported"]

/**
 * What one counted thing is (lib/count-unit.ts): an alert, by binary package, or a finding, by
 * source package (Alert.findingKey: the alerts of one asset sharing a source package, its
 * version and a vulnerability). Every query below groups the alerts by this key first and
 * counts the groups, so a finding counts once: as KEV, Critical, overdue, without a fix, when
 * any of its alerts is; detected when its first alert was, resolved when its last resolution
 * in the period was. By binary package each group is one alert, as these counted before.
 */
const unitKey = (unit: CountUnit, alias = "a") =>
  unit === "source" ? Prisma.raw(`${alias}."findingKey"`) : Prisma.raw(`${alias}.id`)

export type OpenNow = {
  assetId: string
  alerts: number
  kev: number
  critical: number
  malicious: number
  overdue: number
  /** Known exploited and past the due date. */
  kevOverdue: number
  overdueLong: number
  noFix: number
  noFixKev: number
  noFixCritical: number
  /** The earliest due date among the long-overdue findings. */
  oldestDue: Date | null
  /** With no due date because BOD 26-04 has them fixed at the next upgrade. */
  nextUpgrade: number
}

/** The open (open or in progress) findings of each asset as they stand at `now`. */
export async function openNow(now: Date, overdueLongDays: number, unit: CountUnit = "binary"): Promise<OpenNow[]> {
  const longAgo = new Date(now.getTime() - overdueLongDays * DAY_MS)
  const rows = await prisma.$queryRaw<Record<keyof OpenNow, string | bigint>[]>`
    WITH g AS (
      SELECT a."assetId",
        bool_or(a."isKev") AS kev,
        bool_or(a."severityTier" = 'critical') AS critical,
        bool_or(a."externalId" LIKE 'MAL-%') AS malicious,
        min(a."dueDate") AS due,
        bool_or(a."bodTimeline" = 'next_upgrade') AS "nextUpgrade",
        bool_or(a."fixedVersion" IS NULL) AS "noFix"
      FROM "Alert" a
      WHERE a.status IN ('open', 'in_progress')
      GROUP BY a."assetId", ${unitKey(unit)}
    )
    SELECT "assetId",
      count(*) AS alerts,
      count(*) FILTER (WHERE kev) AS kev,
      count(*) FILTER (WHERE critical) AS critical,
      count(*) FILTER (WHERE malicious) AS malicious,
      count(*) FILTER (WHERE due < ${now}) AS overdue,
      count(*) FILTER (WHERE kev AND due < ${now}) AS "kevOverdue",
      count(*) FILTER (WHERE due < ${longAgo}) AS "overdueLong",
      count(*) FILTER (WHERE due IS NULL AND "nextUpgrade") AS "nextUpgrade",
      count(*) FILTER (WHERE "noFix") AS "noFix",
      count(*) FILTER (WHERE "noFix" AND kev) AS "noFixKev",
      count(*) FILTER (WHERE "noFix" AND critical) AS "noFixCritical",
      min(due) FILTER (WHERE due < ${longAgo}) AS "oldestDue"
    FROM g
    GROUP BY "assetId"
  `
  return rows.map((r) => ({
    oldestDue: (r.oldestDue as unknown as Date | null) ?? null,
    assetId: String(r.assetId),
    alerts: Number(r.alerts),
    kev: Number(r.kev),
    critical: Number(r.critical),
    malicious: Number(r.malicious),
    overdue: Number(r.overdue),
    kevOverdue: Number(r.kevOverdue),
    overdueLong: Number(r.overdueLong),
    nextUpgrade: Number(r.nextUpgrade),
    noFix: Number(r.noFix),
    noFixKev: Number(r.noFixKev),
    noFixCritical: Number(r.noFixCritical),
  }))
}

export type NoFixRisk = {
  assetId: string
  /** The source package, or the package when there is none: what a fix would come to. */
  target: string
  fixStatus: string | null
  alerts: number
  kev: number
  critical: number
}

/** Open findings with no fixed version that are known exploited or Critical, per asset, package and fix status. */
export async function noFixRisks(unit: CountUnit = "binary"): Promise<NoFixRisk[]> {
  const key = unitKey(unit, `"Alert"`)
  const rows = await prisma.$queryRaw<{ assetId: string; target: string; fixStatus: string | null; alerts: bigint; kev: bigint; critical: bigint }[]>`
    SELECT "assetId", coalesce("sourcePackage", "packageName") AS target, "fixStatus",
      count(DISTINCT ${key}) AS alerts,
      count(DISTINCT ${key}) FILTER (WHERE "isKev") AS kev,
      count(DISTINCT ${key}) FILTER (WHERE "severityTier" = 'critical') AS critical
    FROM "Alert"
    WHERE status IN ('open', 'in_progress') AND "fixedVersion" IS NULL
      AND ("isKev" OR "severityTier" = 'critical')
    GROUP BY 1, 2, 3
  `
  return rows.map((r) => ({ ...r, alerts: Number(r.alerts), kev: Number(r.kev), critical: Number(r.critical) }))
}

export type MaliciousFinding = { assetId: string; packageName: string; packageVersion: string; ecosystem: string; externalId: string }

/** Open findings of a malicious package (OpenSSF's MAL- records). */
export function maliciousOpen(): Promise<MaliciousFinding[]> {
  return prisma.alert.findMany({
    where: { status: { in: ["open", "in_progress"] }, externalId: { startsWith: "MAL-" } },
    select: { assetId: true, packageName: true, packageVersion: true, ecosystem: true, externalId: true },
    orderBy: [{ assetId: "asc" }, { packageName: "asc" }],
  })
}

export type Flows = {
  assetId: string
  /** Findings first detected in the period. */
  detected: number
  /**
   * Findings resolved in the period (each once, however often it was resolved and reopened),
   * not counting those a scan closed without a fix (NOT_A_FIX_REASONS in lib/scan-resolve.ts).
   */
  resolved: number
  /** Of those, the ones with a due date, and the ones resolved by it. */
  resolvedWithDue: number
  resolvedOnTime: number
  /** Days from detection to resolution, summed, and how many, for Critical and High. */
  daysToResolveCritical: number
  resolvedCritical: number
  daysToResolveHigh: number
  resolvedHigh: number
  /** How many took each time to resolve, in tenths of a day, for Critical and High: [tenths, count]. */
  spreadCritical: [number, number][]
  spreadHigh: [number, number][]
  /** Findings set to accepted risk in the period, and set aside for any other reason. */
  accepted: number
  ignoredOther: number
}

const acceptedLabel = IGNORE_REASONS.accepted_risk

/** What happened in [from, to) to the findings of each asset. */
export async function flows(period: ReportPeriod, unit: CountUnit = "binary"): Promise<Flows[]> {
  const { from, to } = period
  const key = unitKey(unit)
  const [detected, resolved, spread, ignored] = await Promise.all([
    prisma.$queryRaw<{ assetId: string; n: bigint }[]>`
      SELECT "assetId", count(*) AS n FROM (
        SELECT a."assetId", min(a."detectedAt") AS detected FROM "Alert" a GROUP BY a."assetId", ${key}
      ) g
      WHERE detected >= ${from} AND detected < ${to}
      GROUP BY "assetId"
    `,
    // The last resolution in the period of each alert, against its detection and due date.
    prisma.$queryRaw<Record<string, string | bigint | number | null>[]>`
      WITH r AS (
        SELECT DISTINCT ON (e."alertId") e."alertId", e."createdAt" AS at
        FROM "AlertEvent" e
        WHERE e.type = ANY(${STATUS_EVENTS}) AND e.data->>'to' = 'resolved'
          AND (e.data->>'reason' IS NULL OR e.data->>'reason' <> ALL(${NOT_A_FIX_REASONS}))
          AND e."createdAt" >= ${from} AND e."createdAt" < ${to}
        ORDER BY e."alertId", e."createdAt" DESC
      )
      , g AS (
        SELECT a."assetId", max(r.at) AS at, min(a."detectedAt") AS detected, min(a."dueDate") AS due,
          min(CASE a."severityTier" WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END) AS rank
        FROM r JOIN "Alert" a ON a.id = r."alertId"
        GROUP BY a."assetId", ${key}
      )
      SELECT "assetId",
        count(*) AS resolved,
        count(*) FILTER (WHERE due IS NOT NULL) AS "withDue",
        count(*) FILTER (WHERE due IS NOT NULL AND at <= due) AS "onTime",
        coalesce(sum(extract(epoch FROM at - detected)) FILTER (WHERE rank = 0), 0) AS "secCritical",
        count(*) FILTER (WHERE rank = 0) AS "nCritical",
        coalesce(sum(extract(epoch FROM at - detected)) FILTER (WHERE rank = 1), 0) AS "secHigh",
        count(*) FILTER (WHERE rank = 1) AS "nHigh"
      FROM g
      GROUP BY "assetId"
    `,
    // The same resolutions counted by time to resolve, for the median: a mean cannot be added
    // up across assets into a median, but these counts can.
    prisma.$queryRaw<{ assetId: string; tier: string; tenths: number; n: bigint }[]>`
      WITH r AS (
        SELECT DISTINCT ON (e."alertId") e."alertId", e."createdAt" AS at
        FROM "AlertEvent" e
        WHERE e.type = ANY(${STATUS_EVENTS}) AND e.data->>'to' = 'resolved'
          AND (e.data->>'reason' IS NULL OR e.data->>'reason' <> ALL(${NOT_A_FIX_REASONS}))
          AND e."createdAt" >= ${from} AND e."createdAt" < ${to}
        ORDER BY e."alertId", e."createdAt" DESC
      )
      , g AS (
        SELECT a."assetId", max(r.at) AS at, min(a."detectedAt") AS detected,
          min(CASE a."severityTier" WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END) AS rank
        FROM r JOIN "Alert" a ON a.id = r."alertId"
        GROUP BY a."assetId", ${key}
      )
      SELECT "assetId", CASE rank WHEN 0 THEN 'critical' ELSE 'high' END AS tier,
        round(extract(epoch FROM at - detected) / 8640)::int AS tenths, count(*) AS n
      FROM g
      WHERE rank IN (0, 1)
      GROUP BY 1, 2, 3
    `,
    // Set aside in the period: accepted risk by the status change that set it, or by a later
    // change of reason (that event stores the reason's label, not its key).
    prisma.$queryRaw<{ assetId: string; accepted: bigint; other: bigint }[]>`
      WITH i AS (
        SELECT e."alertId",
          bool_or(
            (e.type = ANY(${STATUS_EVENTS}) AND e.data->>'ignoreReason' = 'accepted_risk')
            OR (e.type = 'ignore_reason_changed' AND e.data->>'to' = ${acceptedLabel})
          ) AS accepted
        FROM "AlertEvent" e
        WHERE e."createdAt" >= ${from} AND e."createdAt" < ${to}
          AND ((e.type = ANY(${STATUS_EVENTS}) AND e.data->>'to' = 'ignored') OR e.type = 'ignore_reason_changed')
        GROUP BY e."alertId"
      )
      , g AS (
        SELECT a."assetId", bool_or(i.accepted) AS accepted
        FROM i JOIN "Alert" a ON a.id = i."alertId"
        GROUP BY a."assetId", ${key}
      )
      SELECT "assetId",
        count(*) FILTER (WHERE accepted) AS accepted,
        count(*) FILTER (WHERE NOT accepted) AS other
      FROM g
      GROUP BY "assetId"
    `,
  ])

  const byAsset = new Map<string, Flows>()
  const row = (assetId: string) => {
    let f = byAsset.get(assetId)
    if (!f) {
      f = {
        assetId, detected: 0, resolved: 0, resolvedWithDue: 0, resolvedOnTime: 0,
        daysToResolveCritical: 0, resolvedCritical: 0, daysToResolveHigh: 0, resolvedHigh: 0,
        spreadCritical: [], spreadHigh: [],
        accepted: 0, ignoredOther: 0,
      }
      byAsset.set(assetId, f)
    }
    return f
  }
  for (const d of detected) row(d.assetId).detected = Number(d.n)
  for (const r of resolved) {
    const f = row(String(r.assetId))
    f.resolved = Number(r.resolved)
    f.resolvedWithDue = Number(r.withDue)
    f.resolvedOnTime = Number(r.onTime)
    f.daysToResolveCritical = Number(r.secCritical) / 86400
    f.resolvedCritical = Number(r.nCritical)
    f.daysToResolveHigh = Number(r.secHigh) / 86400
    f.resolvedHigh = Number(r.nHigh)
  }
  for (const s of spread) {
    const f = row(s.assetId)
    const counts = s.tier === "critical" ? f.spreadCritical : f.spreadHigh
    counts.push([Number(s.tenths), Number(s.n)])
  }
  for (const i of ignored) {
    const f = row(i.assetId)
    f.accepted = Number(i.accepted)
    f.ignoredOther = Number(i.other)
  }
  return [...byAsset.values()]
}

export type OpenAt = {
  assetId: string
  point: number
  open: number
  /** Of those, the ones past their due date at the point (the due date as it is now). */
  overdue: number
  /** Of those, the ones detected over `agedDays` before the point. */
  aged: number
}

/**
 * How many findings of each asset were open (open or in progress) at each of `points`.
 *
 * Every alert is open from its detection until its first status event; each status event then
 * holds until the next. An alert with no status events at all (from before they were recorded)
 * is open until resolvedAt, or updatedAt when it is set aside without one, which is the closest
 * the columns can say.
 */
export async function openAt(points: Date[], agedDays: number, unit: CountUnit = "binary"): Promise<OpenAt[]> {
  const key = unitKey(unit)
  if (points.length === 0) return []
  // Columns hold UTC without a zone; a zone in the text is ignored by the cast, leaving UTC.
  const isoPoints = points.map((p) => p.toISOString())
  const rows = await prisma.$queryRaw<{ assetId: string; i: bigint; open: bigint; overdue: bigint; aged: bigint }[]>`
    WITH pts AS (
      SELECT t, i FROM unnest(${isoPoints}::timestamp[]) WITH ORDINALITY AS x(t, i)
    ),
    ev AS (
      SELECT e."alertId", e."createdAt" AS since, e.data->>'to' AS st,
        lead(e."createdAt") OVER (PARTITION BY e."alertId" ORDER BY e."createdAt", e.id) AS until
      FROM "AlertEvent" e
      WHERE e.type = ANY(${STATUS_EVENTS}) AND e.data ? 'to'
    ),
    first_ev AS (
      SELECT "alertId", min(since) AS at FROM ev GROUP BY "alertId"
    ),
    segs AS (
      SELECT a."assetId", ${key} AS k, a."detectedAt" AS since,
        coalesce(f.at, CASE WHEN a.status IN ('open', 'in_progress') THEN NULL ELSE coalesce(a."resolvedAt", a."updatedAt") END) AS until,
        'open' AS st, a."dueDate" AS due, a."detectedAt" AS detected
      FROM "Alert" a LEFT JOIN first_ev f ON f."alertId" = a.id
      UNION ALL
      SELECT a."assetId", ${key}, ev.since, ev.until, ev.st, a."dueDate", a."detectedAt"
      FROM ev JOIN "Alert" a ON a.id = ev."alertId"
    )
    SELECT s."assetId", p.i, count(DISTINCT s.k) AS open,
      count(DISTINCT s.k) FILTER (WHERE s.due < p.t) AS overdue,
      count(DISTINCT s.k) FILTER (WHERE s.detected < p.t - make_interval(days => ${agedDays}::int)) AS aged
    FROM segs s JOIN pts p ON s.since <= p.t AND (s.until IS NULL OR s.until > p.t)
    WHERE s.st IN ('open', 'in_progress')
    GROUP BY s."assetId", p.i
  `
  return rows.map((r) => ({ assetId: r.assetId, point: Number(r.i) - 1, open: Number(r.open), overdue: Number(r.overdue), aged: Number(r.aged) }))
}

export type AcceptedRisk = {
  assetId: string
  /** The finding it belongs to (Alert.findingKey), to count it once by source package. */
  findingKey: string | null
  packageName: string
  sourcePackage: string | null
  isKev: boolean
  critical: boolean
  /** The latest acceptance: when, by whom and the reason given, when recorded. */
  acceptedAt: Date | null
  acceptedBy: string | null
  reason: string | null
}

/** The findings now set aside as accepted risk that are known exploited or Critical. */
export async function acceptedRisks(): Promise<AcceptedRisk[]> {
  const rows = await prisma.$queryRaw<(Omit<AcceptedRisk, "critical"> & { tier: string | null })[]>`
    SELECT a."assetId", a."findingKey", a."packageName", a."sourcePackage", a."isKev", a."severityTier" AS tier,
      acc.at AS "acceptedAt", acc.who AS "acceptedBy", acc.reason
    FROM "Alert" a
    LEFT JOIN LATERAL (
      SELECT e."createdAt" AS at, e.data->>'userName' AS who, e.data->>'reason' AS reason
      FROM "AlertEvent" e
      WHERE e."alertId" = a.id AND (
        (e.type = ANY(${STATUS_EVENTS}) AND e.data->>'to' = 'ignored' AND e.data->>'ignoreReason' = 'accepted_risk')
        OR (e.type = 'ignore_reason_changed' AND e.data->>'to' = ${acceptedLabel})
      )
      ORDER BY e."createdAt" DESC
      LIMIT 1
    ) acc ON true
    WHERE a.status = 'ignored' AND a."ignoreReason" = 'accepted_risk'
      AND (a."isKev" OR a."severityTier" = 'critical')
  `
  return rows.map(({ tier, ...r }) => ({ ...r, critical: tier === "critical" }))
}

/** Due dates in bulk: every alert of a scope in one statement. Server only; the rules are lib/sla.ts and lib/bod-26-04.ts. */
import { Prisma } from "@prisma/client"
import { prisma } from "@/lib/db"
import { BOD_ASSUMED, BOD_TABLE, BOD_TIMELINES, type CisaFacts } from "@/lib/bod-26-04"
import { INTERNET_FACING_TAG } from "@/lib/default-tags"
import { DEFAULT_SLA_CONFIG, type SlaConfig } from "@/lib/sla"
import { writeInSlices } from "@/lib/in-slices"

/** The saved SLA settings over the defaults. */
export async function loadSlaConfig(): Promise<SlaConfig> {
  const setting = await prisma.setting.findUnique({ where: { key: "sla_config" } })
  if (!setting) return DEFAULT_SLA_CONFIG
  try {
    return { ...DEFAULT_SLA_CONFIG, ...(JSON.parse(setting.value) as Partial<SlaConfig>) }
  } catch {
    return DEFAULT_SLA_CONFIG
  }
}

const ACTIVE = Prisma.sql`a."status" IN ('open', 'in_progress')`

/**
 * BOD 26-04: the table's row for each alert, and its due date. The clock starts at the earlier of
 * detection and the addition to KEV. CISA gives that addition as a day, with no time, and its own
 * due dates are days as well (added on the 20th, 3 days: due the 23rd), so it counts from the end
 * of the day (23:59:59 UTC), which puts the due date on the same day as CISA's.
 */
function setBodDates(scope: Prisma.Sql): Prisma.Sql {
  const table = Prisma.join(BOD_TABLE.map((r) =>
    Prisma.sql`(${r.exposed}::boolean, ${r.kev}::boolean, ${r.automatable}::boolean, ${r.total}::boolean, ${r.timeline}::text, ${BOD_TIMELINES[r.timeline].days}::int)`))
  return Prisma.sql`
    WITH exposed AS (
      SELECT DISTINCT at."assetId" FROM "AssetTag" at JOIN "Tag" t ON t."id" = at."tagId"
      WHERE t."name" = ${INTERNET_FACING_TAG} AND t."type" = 'asset'
    ), bod (exposed, kev, automatable, total, timeline, days) AS (VALUES ${table}),
    want AS (
      SELECT a."id", bod.timeline,
             LEAST(a."detectedAt", CASE WHEN a."isKev" THEN a."kevDateAdded" + interval '1 day' - interval '1 second' END) + bod.days * interval '1 day' AS due
      FROM "Alert" a
      LEFT JOIN exposed e ON e."assetId" = a."assetId"
      JOIN bod ON bod.exposed = (e."assetId" IS NOT NULL) AND bod.kev = a."isKev"
        AND bod.automatable = (COALESCE(a."ssvcAutomatable", ${BOD_ASSUMED.ssvcAutomatable}) = 'yes')
        AND bod.total = (COALESCE(a."ssvcTechnicalImpact", ${BOD_ASSUMED.ssvcTechnicalImpact}) = 'total')
      WHERE ${ACTIVE} ${scope}
    )
    UPDATE "Alert" a SET "bodTimeline" = want.timeline, "dueDate" = want.due
    FROM want
    WHERE a."id" = want."id" AND (a."bodTimeline" IS DISTINCT FROM want.timeline OR a."dueDate" IS DISTINCT FROM want.due)`
}

/** By severity: calculateDueDate (lib/sla.ts) as SQL. LEAST passes over a NULL. */
function setSeverityDates(config: SlaConfig, scope: Prisma.Sql): Prisma.Sql {
  return Prisma.sql`
    WITH want AS (
      SELECT a."id", LEAST(
        a."detectedAt" + CASE
          WHEN a."isKev" AND a."kevNoticedAt" IS NULL THEN ${config.kevSlaHours}::float8
          WHEN a."severityTier" = 'critical' THEN ${config.slaCriticalHours}::float8
          WHEN a."severityTier" = 'high' THEN ${config.slaHighHours}::float8
          WHEN a."severityTier" = 'medium' THEN ${config.slaMediumDays * 24}::float8
          WHEN a."severityTier" = 'low' THEN ${config.slaLowDays * 24}::float8
        END * interval '1 hour',
        CASE WHEN a."isKev" THEN a."kevNoticedAt" + ${config.kevSlaHours}::float8 * interval '1 hour' END
      ) AS due
      FROM "Alert" a WHERE ${ACTIVE} ${scope}
    )
    UPDATE "Alert" a SET "bodTimeline" = NULL, "dueDate" = want.due
    FROM want
    WHERE a."id" = want."id" AND (a."bodTimeline" IS NOT NULL OR a."dueDate" IS DISTINCT FROM want.due)`
}

/** Sets the due date of every open and in-progress alert by the saved settings; returns how many changed. */
export async function recalculateDueDates(): Promise<number> {
  const config = await loadSlaConfig()
  return prisma.$executeRaw(config.mode === "bod_26_04" ? setBodDates(Prisma.empty) : setSeverityDates(config, Prisma.empty))
}

/**
 * Brings the due dates in step with what they follow, after a scan, a metadata refresh, a tag
 * change, or a closed alert opened again (closed ones are not kept up to date): for the given
 * assets or alerts, or all of them. Under BOD 26-04 that is every active alert. By
 * severity, each alert already gets its date when it is raised or changes tier, and keeps the one
 * from older settings until someone recalculates. Two kinds are set right all the same: an alert
 * still dated by BOD 26-04 (closed when the mode was switched, reopened since), and one whose CVE
 * joined KEV later, which versions up to 0.18.0 dated from its detection.
 */
export async function syncDueDates({ assetIds, alertIds }: { assetIds?: string[]; alertIds?: string[] } = {}): Promise<number> {
  if (assetIds?.length === 0 || alertIds?.length === 0) return 0
  const config = await loadSlaConfig()
  const scope = Prisma.sql`${assetIds ? Prisma.sql`AND a."assetId" = ANY(${assetIds})` : Prisma.empty} ${alertIds ? Prisma.sql`AND a."id" = ANY(${alertIds})` : Prisma.empty}`
  return prisma.$executeRaw(config.mode === "bod_26_04"
    ? setBodDates(scope)
    : setSeverityDates(config, Prisma.sql`${scope} AND (a."bodTimeline" IS NOT NULL OR a."kevNoticedAt" IS NOT NULL)`))
}

/**
 * Stores CISA's facts on alerts that share them. As SQL, so "updatedAt" stays: the first scan or
 * refresh after an upgrade fills them in on every alert, which is no change to any of them.
 */
export async function writeCisaFacts(alertIds: string[], facts: CisaFacts): Promise<void> {
  await writeInSlices(alertIds, (ids) => prisma.$executeRaw`
    UPDATE "Alert" SET "kevDateAdded" = ${facts.kevDateAdded}, "ssvcAutomatable" = ${facts.ssvcAutomatable}, "ssvcTechnicalImpact" = ${facts.ssvcTechnicalImpact}
    WHERE "id" = ANY(${ids})`, 5_000)
}

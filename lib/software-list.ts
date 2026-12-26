import { Prisma } from "@prisma/client"
import { prisma } from "@/lib/db"
import { escapeLike } from "@/lib/like"
import { countSeverityByKey, emptySeverityCounts, type SeverityCounts } from "@/lib/severity"
import { INSTALLED_PROGRAM_TYPE, softwareTypeLabel, type SoftwareQuery, type SoftwareRow, type SoftwareSortColumn, type SoftwareTag } from "@/lib/software-query"

/** Packages and installed programs of every asset as one list, narrowed by the query. */
function matching(query: SoftwareQuery): Prisma.Sql {
  const where: Prisma.Sql[] = []
  if (query.q) {
    const like = `%${escapeLike(query.q)}%`
    where.push(Prisma.sql`(s."name" ILIKE ${like} OR s."sourcePackage" ILIKE ${like} OR s."publisher" ILIKE ${like})`)
  }
  if (query.version) where.push(Prisma.sql`s."version" ILIKE ${`%${escapeLike(query.version)}%`}`)
  if (query.types.length) where.push(Prisma.sql`s."type" IN (${Prisma.join(query.types)})`)
  if (query.assets.length) where.push(Prisma.sql`s."assetId" IN (${Prisma.join(query.assets)})`)
  // As the Alerts list filters by tag. Package tags are for packages, not for a program of the same name.
  if (query.tags.length) {
    where.push(Prisma.sql`(s."assetId" IN (SELECT "assetId" FROM "AssetTag" WHERE "tagId" IN (${Prisma.join(query.tags)}))
      OR (s."type" <> ${INSTALLED_PROGRAM_TYPE} AND s."name" IN (SELECT "packageName" FROM "PackageTag" WHERE "tagId" IN (${Prisma.join(query.tags)}))))`)
  }
  return Prisma.sql`(
    SELECT "id", "assetId", "name", "version", "ecosystem" AS "type", "sourcePackage", "location",
      NULL::text AS "publisher", ARRAY[]::text[] AS "installedFor"
    FROM "Package"
    UNION ALL
    SELECT "id", "assetId", "name", "version", ${INSTALLED_PROGRAM_TYPE}::text, NULL, NULL, "publisher", "installedFor"
    FROM "InstalledProgram"
  ) s JOIN "Asset" a ON a."id" = s."assetId" ${where.length ? Prisma.sql`WHERE ${Prisma.join(where, " AND ")}` : Prisma.empty}`
}

const OPEN_STATUSES = ["open", "in_progress"]

// Joined only to sort by it: it reads every open alert.
const OPEN_ALERT_RANKS = Prisma.sql`LEFT JOIN (
    SELECT "assetId", "packageName", "packageVersion",
      sum(CASE "severityTier" WHEN 'critical' THEN 1000000 WHEN 'high' THEN 10000 WHEN 'medium' THEN 100 WHEN 'low' THEN 1 ELSE 0 END) AS "rank"
    FROM "Alert" WHERE "status" IN (${Prisma.join(OPEN_STATUSES)}) GROUP BY 1, 2, 3
  ) o ON o."assetId" = s."assetId" AND o."packageName" = s."name" AND o."packageVersion" = s."version"`

// Joined only to sort by it: the first tag a row shows.
const FIRST_TAGS = Prisma.sql`LEFT JOIN (
    SELECT x."assetId", min(lower(t."name")) AS "first" FROM "AssetTag" x JOIN "Tag" t ON t."id" = x."tagId" GROUP BY 1
  ) ta ON ta."assetId" = s."assetId"
  LEFT JOIN (
    SELECT x."packageName", min(lower(t."name")) AS "first" FROM "PackageTag" x JOIN "Tag" t ON t."id" = x."tagId" GROUP BY 1
  ) tp ON tp."packageName" = s."name" AND s."type" <> ${INSTALLED_PROGRAM_TYPE}`

const TAG_FIELDS = { select: { id: true, name: true, color: true, isDefault: true } } as const

/** The tags of each row of one page: its asset's, and its package's. */
async function tagsOf(rows: { assetId: string; name: string; type: string }[]): Promise<(row: { assetId: string; name: string; type: string }) => SoftwareTag[]> {
  const [assetTags, packageTags] = await Promise.all([
    prisma.assetTag.findMany({ where: { assetId: { in: [...new Set(rows.map((r) => r.assetId))] } }, select: { assetId: true, tag: TAG_FIELDS } }),
    prisma.packageTag.findMany({ where: { packageName: { in: [...new Set(rows.map((r) => r.name))] } }, select: { packageName: true, tag: TAG_FIELDS } }),
  ])
  return (row) => {
    const tags = [
      ...assetTags.filter((t) => t.assetId === row.assetId),
      ...(row.type === INSTALLED_PROGRAM_TYPE ? [] : packageTags.filter((t) => t.packageName === row.name)),
    ].map((t) => t.tag)
    return [...new Map(tags.map((t) => [t.id, t])).values()].sort((a, b) => a.name.localeCompare(b.name))
  }
}

const packageKey = (assetId: string, name: string, version: string) => JSON.stringify([assetId, name, version])

/**
 * The open alerts of the rows of one page, by name and version as on an asset's Packages tab:
 * what the Alerts list shows for the link.
 */
async function openAlertCounts(rows: { assetId: string; name: string; version: string; type: string }[]): Promise<Map<string, SeverityCounts>> {
  const packages = rows.filter((r) => r.type !== INSTALLED_PROGRAM_TYPE)
  if (packages.length === 0) return new Map()
  const alerts = await prisma.alert.findMany({
    where: {
      status: { in: OPEN_STATUSES },
      OR: packages.map((r) => ({ assetId: r.assetId, packageName: r.name, packageVersion: r.version })),
    },
    select: { assetId: true, packageName: true, packageVersion: true, severity: true, cvssScore: true },
  })
  return countSeverityByKey(alerts, (a) => packageKey(a.assetId, a.packageName, a.packageVersion))
}

const SORT_KEYS: Record<SoftwareSortColumn, Prisma.Sql> = {
  name: Prisma.sql`lower(s."name")`,
  version: Prisma.sql`v."key"`,
  type: Prisma.sql`lower(CASE s."type" WHEN ${INSTALLED_PROGRAM_TYPE} THEN ${softwareTypeLabel(INSTALLED_PROGRAM_TYPE)} WHEN '' THEN ${softwareTypeLabel("")} ELSE s."type" END)`,
  asset: Prisma.sql`lower(s."assetName")`,
  tags: Prisma.sql`LEAST(ta."first", tp."first")`,
  // The first of the details the page shows; a row without any comes last either way.
  // How severe the worst are, as the Packages tab of an asset sorts them. Not checked comes last either way.
  alerts: Prisma.sql`CASE WHEN s."type" <> ${INSTALLED_PROGRAM_TYPE} THEN COALESCE(o."rank", 0) END`,
  details: Prisma.sql`lower(COALESCE(NULLIF(s."sourcePackage", s."name"), s."publisher", s."installedFor"[1], s."location"))`,
}

/**
 * The column asked for, then by name, version and asset. Without one, a search puts exact
 * matches of the name first and then those of the source package.
 */
function order(query: SoftwareQuery): Prisma.Sql {
  let first = Prisma.empty
  if (query.sort) {
    first = Prisma.sql`${SORT_KEYS[query.sort.column]} ${query.sort.desc ? Prisma.sql`DESC` : Prisma.sql`ASC`} NULLS LAST,`
  } else if (query.q) {
    first = Prisma.sql`CASE WHEN lower(s."name") = lower(${query.q}) THEN 0 WHEN lower(s."sourcePackage") = lower(${query.q}) THEN 1 ELSE 2 END,`
  }
  return Prisma.sql`ORDER BY ${first} lower(s."name"), s."name", v."key", lower(s."assetName"), s."id"`
}

/**
 * One page of what is installed across the assets. A page past the end is the last page,
 * and `page` says which page it is.
 *
 * Versions are ordered with the numbers in them read as numbers (3.0.9 before 3.0.13), by
 * padding each to 20 digits. That is slow, so it is done once for each distinct version. It
 * is an order to read a list in, not the rules of dpkg or rpm.
 */
export async function listSoftwarePage(query: SoftwareQuery): Promise<{ rows: SoftwareRow[]; total: number; assets: number; page: number }> {
  const from = matching(query)
  const [counts] = await prisma.$queryRaw<{ total: bigint; assets: bigint }[]>`
    SELECT count(*) AS total, count(DISTINCT s."assetId") AS assets FROM ${from}`
  const total = Number(counts.total)
  const page = Math.min(query.page, Math.max(1, Math.ceil(total / query.pageSize)))
  const rows = await prisma.$queryRaw<Omit<SoftwareRow, "alerts" | "tags">[]>`
    WITH s AS MATERIALIZED (SELECT s.*, a."name" AS "assetName" FROM ${from}),
    v AS MATERIALIZED (
      SELECT "version", regexp_replace(regexp_replace("version", '[0-9]+', '00000000000000000000\\&', 'g'), '[0-9]*([0-9]{20})', '\\1', 'g') COLLATE "C" AS "key"
      FROM (SELECT DISTINCT "version" FROM s) d
    )
    SELECT s.* FROM s JOIN v ON v."version" = s."version" ${query.sort?.column === "alerts" ? OPEN_ALERT_RANKS : query.sort?.column === "tags" ? FIRST_TAGS : Prisma.empty}
    ${order(query)} LIMIT ${query.pageSize} OFFSET ${(page - 1) * query.pageSize}`
  const [alerts, tags] = await Promise.all([openAlertCounts(rows), tagsOf(rows)])
  return {
    rows: rows.map((r) => ({ ...r, tags: tags(r), alerts: r.type === INSTALLED_PROGRAM_TYPE ? null : alerts.get(packageKey(r.assetId, r.name, r.version)) ?? emptySeverityCounts() })),
    total,
    assets: Number(counts.assets),
    page,
  }
}

/** What the filters offer: the types in use, and every asset and tag. */
export async function softwareFilterOptions(): Promise<{ types: string[]; assets: { id: string; name: string }[]; tags: { id: string; name: string }[] }> {
  const [ecosystems, program, assets, tags] = await Promise.all([
    prisma.package.groupBy({ by: ["ecosystem"], orderBy: { ecosystem: "asc" } }),
    prisma.installedProgram.findFirst({ select: { id: true } }),
    prisma.asset.findMany({ select: { id: true, name: true }, orderBy: { name: "asc" } }),
    prisma.tag.findMany({ select: { id: true, name: true }, orderBy: { name: "asc" } }),
  ])
  return { types: [...ecosystems.map((e) => e.ecosystem), ...(program ? [INSTALLED_PROGRAM_TYPE] : [])], assets, tags }
}

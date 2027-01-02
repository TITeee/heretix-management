/**
 * What the MCP server's tools answer, as plain data (lib/mcp/server.ts registers them). They only
 * read. Lists come from the queries the console's own pages run, so an agent and a person looking
 * at the Alerts or Software page see the same rows and totals.
 *
 * Texts written by others (CVE descriptions, workarounds) go under `vendorText`, apart from what
 * heretix states: they can say anything, an instruction to the agent included.
 */
import { Prisma } from "@prisma/client"
import { prisma } from "@/lib/db"
import { listAlertPage } from "@/lib/alerts/query"
import { DEFAULT_STATUSES, parseAlertQuery, type AlertQuery } from "@/lib/alerts/query-params"
import type { AlertStatus } from "@/lib/alerts/status"
import { INTERNET_FACING_TAG } from "@/lib/default-tags"
import { distroPriorityLabel } from "@/lib/distro-priority"
import { getVulnerabilityById } from "@/lib/heretix-api"
import { escapeLike } from "@/lib/like"
import { logger } from "@/lib/logger"
import { slaBrief, slaDetail } from "@/lib/mcp/sla"
import { REBUILD_ESTIMATE } from "@/lib/remediation"
import { loadPlanDocument } from "@/lib/remediation-plan-data"
import type { PlanAlertLine, PlanItem } from "@/lib/remediation-plan"
import { getScanStatuses } from "@/lib/scan-status"
import { getAlertSeverityTier, type SeverityTier } from "@/lib/severity"
import { loadSlaConfig } from "@/lib/sla-dates"
import type { SlaStatus } from "@/lib/sla"
import { listSoftwarePage } from "@/lib/software-list"
import { INSTALLED_PROGRAM_TYPE, softwareTypeLabel } from "@/lib/software-query"
import { collectWorkarounds } from "@/lib/workarounds"

/** Something the caller can put right (an asset that does not exist, ...); its message is the answer. */
export class McpInputError extends Error {}

/** What a call answers, and what the audit log says of it. */
export type ToolResult = { data: Record<string, unknown>; target: string | null; outcome: string }

const MAX_SUMMARY = 200
const MAX_TEXT = 6_000
const MAX_LISTED = 20

function shorten(text: string | null | undefined, max: number): string | null {
  const s = text?.trim()
  if (!s) return null
  return s.length > max ? `${s.slice(0, max)}…` : s
}
const oneLine = (text: string | null | undefined) => shorten(text?.replace(/\s+/g, " "), MAX_SUMMARY)
const iso = (d: Date | null | undefined) => d?.toISOString() ?? null

const pageInfo = (total: number, page: number, limit: number, returned: number) => ({
  total, page, returned, hasMore: page * limit < total,
})

const INVENTORY_UNKNOWN =
  "When this inventory was collected is not known (registered by hand, or imported before heretix kept the time). Do not take a missing package as proof that it is not installed."

/** An asset by hostname, which is unique, or by display name when only one has it. */
async function findAsset(nameOrHost: string) {
  const include = { assetTags: { select: { tag: { select: { name: true, type: true } } } } }
  const byHost = await prisma.asset.findUnique({ where: { hostname: nameOrHost }, include })
  if (byHost) return byHost
  const byName = await prisma.asset.findMany({ where: { name: nameOrHost }, include, take: 2 })
  if (byName.length === 1) return byName[0]
  throw new McpInputError(byName.length === 0
    ? `No asset has the hostname or name "${shorten(nameOrHost, 100)}". Use list_assets to find it.`
    : `More than one asset is named "${shorten(nameOrHost, 100)}". Give its hostname (see list_assets).`)
}

export type ListAssetsInput = { search?: string; tag?: string; page?: number; limit?: number }

export async function listAssets({ search, tag, page = 1, limit = 50 }: ListAssetsInput, now = new Date()): Promise<ToolResult> {
  const like = search?.trim() ? { contains: escapeLike(search.trim()), mode: "insensitive" as const } : null
  const where: Prisma.AssetWhereInput = {
    ...(like ? { OR: [{ name: like }, { hostname: like }] } : {}),
    ...(tag?.trim() ? { assetTags: { some: { tag: { name: { equals: escapeLike(tag.trim()), mode: "insensitive" } } } } } : {}),
  }
  const [total, assets, config] = await Promise.all([
    prisma.asset.count({ where }),
    prisma.asset.findMany({
      where,
      orderBy: [{ name: "asc" }, { id: "asc" }],
      skip: (page - 1) * limit,
      take: limit,
      include: { assetTags: { select: { tag: { select: { name: true } } } }, _count: { select: { packages: true } } },
    }),
    loadSlaConfig(),
  ])
  const ids = assets.map((a) => a.id)
  // Counted as the Alerts list shows rows: one per source package, version and vulnerability.
  const [counts, scans] = await Promise.all([
    ids.length === 0 ? [] : prisma.$queryRaw<{ assetId: string; open: number; kev: number; overdue: number }[]>`
      SELECT "assetId", count(*)::int AS "open", (count(*) FILTER (WHERE "kev"))::int AS "kev", (count(*) FILTER (WHERE "overdue"))::int AS "overdue"
      FROM (
        SELECT "assetId", bool_or("isKev") AS "kev", bool_or("dueDate" < ${now}) AS "overdue"
        FROM "Alert" WHERE "status" IN ('open', 'in_progress') AND "assetId" IN (${Prisma.join(ids)})
        GROUP BY "assetId", "findingKey"
      ) findings GROUP BY 1`,
    getScanStatuses(),
  ])
  const byAsset = new Map(counts.map((c) => [c.assetId, c]))
  return {
    data: {
      ...pageInfo(total, page, limit, assets.length),
      assets: assets.map((a) => {
        const c = byAsset.get(a.id)
        return {
          hostname: a.hostname,
          name: a.name,
          type: a.assetType,
          os: a.osName,
          tags: a.assetTags.map((t) => t.tag.name).sort(),
          packages: a._count.packages,
          inventoryCollectedAt: iso(a.inventoryAt),
          lastScanAt: iso(scans.get(a.id)?.lastSuccessAt),
          alerts: { open: c?.open ?? 0, kev: c?.kev ?? 0, overdue: config.slaEnabled ? c?.overdue ?? 0 : null },
        }
      }),
    },
    target: null,
    outcome: `${assets.length} of ${total}`,
  }
}

export const ALERT_SORTS = ["due_date", "cvss", "epss", "detected"] as const

export type SearchAlertsInput = {
  asset?: string
  tag?: string
  cve?: string
  package?: string
  severity?: SeverityTier[]
  kev?: boolean
  sla?: SlaStatus[]
  fix?: "available" | "none"
  in_use?: ("yes" | "no" | "unknown")[]
  status?: AlertStatus[]
  sort?: (typeof ALERT_SORTS)[number]
  page?: number
  limit?: number
}

const SORTS: Record<(typeof ALERT_SORTS)[number], AlertQuery["sort"]> = {
  due_date: { column: "dueDate", desc: false },
  cvss: { column: "cvssScore", desc: true },
  epss: { column: "epssScore", desc: true },
  detected: { column: "detectedAt", desc: true },
}

export async function searchAlerts(input: SearchAlertsInput, now = new Date()): Promise<ToolResult> {
  const { page = 1, limit = 25 } = input
  const config = await loadSlaConfig()
  if (input.sla?.length && !config.slaEnabled) {
    throw new McpInputError("SLA tracking is turned off in Settings, so alerts cannot be narrowed by it.")
  }
  const asset = input.asset ? await findAsset(input.asset) : null
  const tags = input.tag
    ? await prisma.tag.findMany({ where: { name: { equals: escapeLike(input.tag.trim()), mode: "insensitive" } }, select: { id: true } })
    : []
  if (input.tag && tags.length === 0) throw new McpInputError(`There is no tag "${shorten(input.tag, 100)}".`)

  const query: AlertQuery = {
    ...parseAlertQuery({}),
    page,
    pageSize: limit,
    sort: SORTS[input.sort ?? (config.slaEnabled ? "due_date" : "cvss")],
    assetIds: asset ? [asset.id] : [],
    tagIds: tags.map((t) => t.id),
    vuln: input.cve?.trim() || null,
    q: input.package?.trim() || null,
    severityTiers: input.severity ?? [],
    risks: input.kev ? ["kev"] : [],
    dues: input.sla ?? [],
    fixes: input.fix ? [input.fix] : [],
    inUses: input.in_use ?? [],
    statuses: input.status?.length ? input.status : DEFAULT_STATUSES,
  }
  const { rows, total } = await listAlertPage(query, now)
  return {
    data: {
      ...pageInfo(total, page, limit, rows.length),
      alerts: rows.map((a) => {
        const members = a._groupMembers ?? [a]
        const inUse = members.some((m) => m.packageInUse === true) ? true : members.some((m) => m.packageInUse === false) ? false : null
        return {
          id: a.id,
          cve: a.externalId,
          asset: a.asset.hostname,
          sourcePackage: a.sourcePackage ?? a.packageName,
          packages: members.length,
          version: a.packageVersion,
          fixedVersion: a.fixedVersion || null,
          fixStatus: a.fixStatus || null,
          severity: getAlertSeverityTier(a.severity, a.cvssScore),
          cvss: a.cvssScore,
          epss: a.epssScore,
          kev: a.isKev,
          inUse,
          status: a.status,
          sla: slaBrief(a, config, now),
          vendorText: { summary: oneLine(a.summary) },
        }
      }),
    },
    target: asset?.hostname ?? input.cve ?? null,
    outcome: `${rows.length} of ${total}`,
  }
}

type Detail = NonNullable<Parameters<typeof collectWorkarounds>[0]> & {
  summary?: string | null
  ssvcExploitation?: string | null
  nvdVulnerability?: { rawData?: { references?: { url?: unknown }[] } | null } | null
  osvVulnerabilities?: { rawData?: { references?: { url?: unknown }[] } | null }[]
}

function referencesOf(detail: Detail | null): string[] {
  const urls = [detail?.nvdVulnerability, ...(detail?.osvVulnerabilities ?? [])]
    .flatMap((v) => (Array.isArray(v?.rawData?.references) ? v.rawData.references : []))
    .map((r) => r?.url)
    .filter((u): u is string => typeof u === "string" && /^https?:\/\//i.test(u) && u.length <= 500)
  return [...new Set(urls)].slice(0, MAX_LISTED)
}

export async function getAlert({ id }: { id: string }, now = new Date()): Promise<ToolResult> {
  const alert = await prisma.alert.findUnique({
    where: { id },
    include: { asset: { include: { assetTags: { select: { tag: { select: { name: true, type: true } } } } } } },
  })
  if (!alert) throw new McpInputError(`There is no alert with the id "${shorten(id, 60)}". Use the id search_alerts gives.`)

  const [members, config, detail] = await Promise.all([
    prisma.alert.findMany({
      where: { findingKey: alert.findingKey },
      select: { packageName: true, packageVersion: true, fixedVersion: true, status: true },
      orderBy: [{ packageName: "asc" }, { id: "asc" }],
    }),
    loadSlaConfig(),
    (getVulnerabilityById(alert.externalId) as Promise<Detail | null>).catch((err) => {
      logger.warn("mcp get_alert: heretix-api lookup failed", { error: err instanceof Error ? err.message : String(err) })
      return undefined
    }),
  ])
  const packages = await prisma.package.findMany({
    where: { assetId: alert.assetId, name: { in: members.map((m) => m.packageName) }, version: alert.packageVersion },
    select: { name: true, inUse: true, usedBy: true, needsRestart: true, restartNeededBy: true },
  })
  const runtime = new Map(packages.map((p) => [p.name, p]))
  const tags = alert.asset.assetTags.map((t) => t.tag)
  const internetFacing = tags.some((t) => t.name === INTERNET_FACING_TAG && t.type === "asset")

  return {
    data: {
      id: alert.id,
      cve: alert.externalId,
      status: alert.status,
      asset: {
        hostname: alert.asset.hostname,
        os: alert.asset.osName,
        tags: tags.map((t) => t.name).sort(),
        inventoryCollectedAt: iso(alert.asset.inventoryAt),
      },
      sourcePackage: alert.sourcePackage ?? alert.packageName,
      version: alert.packageVersion,
      ecosystem: alert.ecosystem,
      packages: members.map((m) => {
        const p = runtime.get(m.packageName)
        return {
          name: m.packageName,
          fixedVersion: m.fixedVersion || null,
          status: m.status,
          installed: p !== undefined,
          inUse: p?.inUse ?? null,
          usedBy: (p?.usedBy ?? []).slice(0, MAX_LISTED),
          needsRestart: p?.needsRestart ?? false,
          restartNeededBy: (p?.restartNeededBy ?? []).slice(0, MAX_LISTED),
        }
      }),
      fixedVersion: alert.fixedVersion || null,
      fixStatus: alert.fixStatus || null,
      fixStatusDetail: alert.fixStatusDetail || null,
      severity: getAlertSeverityTier(alert.severity, alert.cvssScore),
      cvss: { score: alert.cvssScore, vector: alert.cvssVector },
      epss: { score: alert.epssScore, percentile: alert.epssPercentile },
      kev: alert.isKev,
      exploitation: detail?.ssvcExploitation ?? null,
      distroRating: distroPriorityLabel(alert.ecosystem, alert.distroPriority),
      distroAdvisory: alert.distroAdvisory,
      component: alert.component,
      detectedAt: alert.detectedAt.toISOString(),
      sla: slaDetail(alert, internetFacing, config, now),
      vendorText: {
        summary: shorten(detail?.summary ?? alert.summary, MAX_TEXT),
        workarounds: collectWorkarounds(detail ?? null, alert).slice(0, 5).map((w) => ({ text: shorten(w.text, MAX_TEXT / 2), sources: w.sources })),
      },
      references: referencesOf(detail ?? null),
      ...(detail === undefined
        ? { note: "heretix-api could not be asked, so workarounds, references and exploitation are missing here; this does not mean there are none." }
        : {}),
    },
    target: alert.asset.hostname,
    outcome: alert.externalId,
  }
}

export type SearchPackagesInput = { name: string; asset?: string; page?: number; limit?: number }

export async function searchPackages({ name, asset: assetName, page = 1, limit = 25 }: SearchPackagesInput): Promise<ToolResult> {
  const asset = assetName ? await findAsset(assetName) : null
  const found = await listSoftwarePage({
    page, pageSize: limit, q: name.trim(), version: null, types: [], assets: asset ? [asset.id] : [], tags: [], sort: null,
  })
  // A page past the end is answered with the last page: here that would repeat rows already given.
  const rows = found.page === page ? found.rows : []
  const [assets, runtime] = await Promise.all([
    prisma.asset.findMany({ where: { id: { in: rows.map((r) => r.assetId) } }, select: { id: true, hostname: true, inventoryAt: true } }),
    prisma.package.findMany({ where: { id: { in: rows.map((r) => r.id) } }, select: { id: true, inUse: true, usedBy: true } }),
  ])
  const assetById = new Map(assets.map((a) => [a.id, a]))
  const runtimeById = new Map(runtime.map((p) => [p.id, p]))
  const searched = asset
    ? { hostname: asset.hostname, inventoryCollectedAt: iso(asset.inventoryAt), packages: await prisma.package.count({ where: { assetId: asset.id } }) }
    : null

  const notes: string[] = []
  if (found.total === 0) {
    notes.push(asset
      ? `No package or installed program of this asset matches "${shorten(name, 100)}" in its name, source package or publisher.`
      : `No asset has a package or installed program matching "${shorten(name, 100)}".`)
    if (asset?.inventoryAt) notes.push("This holds for the inventory collected at the time given, not for what was installed since.")
    notes.push("Software installed without a package manager may not be in an inventory.")
  }
  if (asset && !asset.inventoryAt) notes.push(INVENTORY_UNKNOWN)

  return {
    data: {
      ...pageInfo(found.total, page, limit, rows.length),
      assetsWithMatch: found.assets,
      ...(searched ? { searched } : {}),
      packages: rows.map((r) => {
        const a = assetById.get(r.assetId)
        const p = runtimeById.get(r.id)
        return {
          name: r.name,
          version: r.version,
          type: softwareTypeLabel(r.type),
          sourcePackage: r.sourcePackage,
          asset: a?.hostname ?? r.assetName,
          inventoryCollectedAt: iso(a?.inventoryAt),
          inUse: p?.inUse ?? null,
          usedBy: (p?.usedBy ?? []).slice(0, MAX_LISTED),
          openAlerts: r.type === INSTALLED_PROGRAM_TYPE ? null : r.alerts,
        }
      }),
      ...(notes.length ? { notes } : {}),
    },
    target: asset?.hostname ?? null,
    outcome: `${rows.length} of ${found.total}`,
  }
}

type Due = { dueDate: Date | null; bodTimeline: string | null }
const lineKey = (externalId: string, name: string, version: string) => JSON.stringify([externalId, name, version])

/** A group's vulnerabilities, each counted once however many binary packages report it. */
function summarizeLines(lines: PlanAlertLine[], due: Map<string, Due>, slaEnabled: boolean, now: Date) {
  const severity: Record<SeverityTier, number> = { critical: 0, high: 0, medium: 0, low: 0, na: 0 }
  const seen = new Set<string>()
  const kev = new Set<string>()
  const overdue = new Set<string>()
  const unscored = new Set<string>()
  let earliest: Date | null = null
  for (const line of lines) {
    if (!seen.has(line.externalId)) {
      seen.add(line.externalId)
      severity[line.severity]++
    }
    if (line.isKev) kev.add(line.externalId)
    const d = due.get(lineKey(line.externalId, line.package, line.version))
    if (d?.dueDate) {
      if (!earliest || d.dueDate < earliest) earliest = d.dueDate
      if (d.dueDate < now) overdue.add(line.externalId)
    } else if (d?.bodTimeline !== "next_upgrade") unscored.add(line.externalId)
  }
  return {
    vulnerabilities: { total: seen.size, bySeverity: severity, kev: [...kev].slice(0, MAX_LISTED) },
    sla: slaEnabled
      ? { earliestDueDate: iso(earliest), overdue: overdue.size, unscored: unscored.size }
      : { status: "disabled" as const },
  }
}

/** What to change, and what else the change brings: only what the kinds of item have in common is left out. */
function changeOf(item: PlanItem): Record<string, unknown> {
  switch (item.kind) {
    case "image_rebuild":
      return {
        baseImage: item.base, newestBuild: item.built, checkedAt: iso(item.checkedAt),
        note: `An estimate: the newest build of the base image does not have these, so building the image again should clear them. ${REBUILD_ESTIMATE} The other steps are what that leaves.`,
      }
    case "os_update":
      return {
        sourcePackage: item.sourcePackage,
        packageManager: item.manager,
        installed: item.binaries.slice(0, MAX_LISTED),
        installedCount: item.binaries.length,
        upgradeTo: item.upgradeTo.slice(0, MAX_LISTED),
        rebootNeeded: item.reboot,
        restart: { known: item.restart.known, services: item.restart.services.slice(0, MAX_LISTED) },
        ...(item.image ? { image: "Built again from an updated base image, not updated in place." } : {}),
      }
    case "product_update":
      return { product: item.product, upgradeTo: item.upgradeTo.slice(0, MAX_LISTED), microsoftUpdates: item.updates }
    case "no_fix":
      return { fixStatus: item.fixStatus, notDependedOn: item.notDependedOn.slice(0, MAX_LISTED), notInUse: item.notInUse.slice(0, MAX_LISTED) }
    default:
      return {
        ecosystem: item.ecosystem, directDependencies: item.roots.slice(0, MAX_LISTED),
        packages: item.packages.slice(0, MAX_LISTED), upgradeTo: item.upgradeTo.slice(0, MAX_LISTED),
      }
  }
}

export type PlanInput = { asset: string; page?: number; limit?: number }

export async function getRemediationPlan({ asset: assetName, page = 1, limit = 15 }: PlanInput, now = new Date()): Promise<ToolResult> {
  const asset = await findAsset(assetName)
  // Workarounds are not read, as for heretix-cli: one request per finding. get_alert gives them.
  const [doc, config, dates] = await Promise.all([
    loadPlanDocument(asset.id, null),
    loadSlaConfig(),
    prisma.alert.findMany({
      where: { assetId: asset.id, status: { in: DEFAULT_STATUSES } },
      select: { externalId: true, packageName: true, packageVersion: true, dueDate: true, bodTimeline: true },
    }),
  ])
  if (!doc) throw new McpInputError(`The asset "${asset.hostname}" is gone.`)
  const due = new Map<string, Due>(dates.map((d) => [lineKey(d.externalId, d.packageName, d.packageVersion), d]))
  const items = doc.items.slice((page - 1) * limit, page * limit)
  return {
    data: {
      asset: { hostname: asset.hostname, os: asset.osName, type: asset.assetType, inventoryCollectedAt: iso(asset.inventoryAt) },
      ...pageInfo(doc.items.length, page, limit, items.length),
      steps: items.map((item) => ({
        kind: item.kind,
        title: item.title,
        ...changeOf(item),
        ...summarizeLines(item.alerts, due, config.slaEnabled, now),
        ...(item.kind === "no_fix" || item.kind === "product_update" ? { workarounds: "Not read here: get_alert gives those of a vulnerability." } : {}),
        checks: item.checks.filter((c) => c.level !== "ok").map((c) => c.text).slice(0, MAX_LISTED),
      })),
    },
    target: asset.hostname,
    outcome: `${items.length} of ${doc.items.length} steps`,
  }
}

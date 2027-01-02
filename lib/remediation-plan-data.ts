import { prisma } from "@/lib/db"
import { getVulnerabilityById } from "@/lib/heretix-api"
import { loadMicrosoftUpdates } from "@/lib/microsoft-updates-data"
import { parseNewestBase, rebuildOf } from "@/lib/newest-base"
import { buildRemediationPlan, compareAlertUrgency } from "@/lib/remediation"
import { buildPlanDocument, type GroupWorkarounds, type PlanAlert, type PlanDocument } from "@/lib/remediation-plan"
import { collectWorkarounds, type WorkaroundDetail } from "@/lib/workarounds"

/**
 * Reads what a remediation plan (lib/remediation-plan.ts) is made of: the asset, its open and
 * in-progress alerts, its packages, and the workarounds of the groups that need them.
 *
 * Workarounds are not stored here: each is in the CVE's advisories on heretix-api, one request per
 * finding. A no-fix group on an RHEL host can hold hundreds, so at most WORKAROUND_LIMIT of a
 * group's findings are read, the most urgent first (KEV, severity, CVSS), WORKAROUND_CONCURRENCY at
 * a time; the plan says how many were left out, and how many could not be read.
 */
export const WORKAROUND_LIMIT = 50
const WORKAROUND_CONCURRENCY = 4

const OPEN_WHERE = { status: { in: ["open", "in_progress"] } }

type Detail = WorkaroundDetail | null
export type DetailFetcher = (externalId: string) => Promise<Detail>

const fetchDetail: DetailFetcher = (id) => getVulnerabilityById(id, { waitOnRateLimit: true })

/** Runs fn over items, a few at a time. */
async function mapPool<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length)
  let next = 0
  const worker = async () => {
    while (next < items.length) {
      const i = next++
      out[i] = await fn(items[i])
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker))
  return out
}

/**
 * The workarounds of each group's most urgent findings, by group key. A CVE shared by several
 * findings is asked about once.
 */
export async function readWorkarounds(
  groups: { key: string; alertIds: string[] }[],
  alerts: Map<string, PlanAlert>,
  fetcher: DetailFetcher = fetchDetail,
): Promise<Map<string, GroupWorkarounds>> {
  const chosen = groups.map((g) => {
    const list = g.alertIds.map((id) => alerts.get(id)).filter((a): a is PlanAlert => !!a).sort(compareAlertUrgency)
    return { key: g.key, read: list.slice(0, WORKAROUND_LIMIT), omitted: Math.max(0, list.length - WORKAROUND_LIMIT) }
  })
  const ids = [...new Set(chosen.flatMap((c) => c.read.map((a) => a.externalId)))]
  const details = new Map<string, Detail | Error>()
  await mapPool(ids, WORKAROUND_CONCURRENCY, async (id) => {
    try {
      details.set(id, await fetcher(id))
    } catch (err) {
      details.set(id, err instanceof Error ? err : new Error(String(err)))
    }
  })

  const out = new Map<string, GroupWorkarounds>()
  for (const c of chosen) {
    const byAlert = new Map<string, ReturnType<typeof collectWorkarounds>>()
    let failed = 0
    for (const a of c.read) {
      const d = details.get(a.externalId)
      if (d instanceof Error) {
        failed++
        continue
      }
      byAlert.set(a.id, collectWorkarounds(d ?? null, { ecosystem: a.ecosystem, packageName: a.packageName, sourcePackage: a.sourcePackage }))
    }
    out.set(c.key, { byAlert, omitted: c.omitted, failed })
  }
  return out
}

/**
 * The plan of an asset; null when the asset does not exist. With no `fetcher` (null) workarounds are
 * not read, and the plan says nothing of them: "none is published" would be a claim nobody checked.
 */
export async function loadPlanDocument(assetId: string, fetcher: DetailFetcher | null = fetchDetail): Promise<PlanDocument | null> {
  const asset = await prisma.asset.findUnique({
    where: { id: assetId },
    select: { name: true, hostname: true, assetType: true, osName: true, scannedAt: true, inventoryAt: true, sbomTool: true, newestBase: true },
  })
  if (!asset) return null

  const [alerts, packages] = await Promise.all([
    prisma.alert.findMany({
      where: { assetId, ...OPEN_WHERE },
      select: {
        id: true, externalId: true, packageName: true, packageVersion: true, ecosystem: true, sourcePackage: true,
        fixedVersion: true, fixStatus: true, distroPriority: true, severity: true, cvssScore: true, isKev: true,
        summary: true, approximateMatch: true,
      },
    }),
    prisma.package.findMany({
      where: { assetId },
      select: {
        name: true, version: true, ecosystem: true, source: true, sourcePackage: true, sourceVersion: true,
        direct: true, inUse: true, usedBy: true, deps: true,
      },
    }),
  ])

  const newestBase = parseNewestBase(asset.newestBase)
  const plan = buildRemediationPlan(alerts, packages, rebuildOf(newestBase))
  const byId = new Map(alerts.map((a) => [a.id, a]))
  const needWorkarounds = [...plan.actions.filter((g) => g.kind === "product_update"), ...plan.noFix]
  const [workarounds, microsoftUpdates] = await Promise.all([
    fetcher ? readWorkarounds(needWorkarounds, byId, fetcher) : new Map<string, GroupWorkarounds>(),
    loadMicrosoftUpdates(assetId, plan.actions),
  ])

  return buildPlanDocument({ asset, newestBase, plan, alerts, packages, workarounds, microsoftUpdates, generatedAt: new Date() })
}

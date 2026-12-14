import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { requireWriter } from "@/lib/write-auth"
import { buildAlertSummary } from "@/components/alerts/alert-summary-badges"
import { countSeverityByKey, type SeverityCounts } from "@/lib/severity"
import { withApiErrorHandling } from "@/lib/api-handler"
import { readJsonBody } from "@/lib/request-body"
import { COUNT_UNIT_COOKIE, parseCountUnit } from "@/lib/count-unit"
import { findingSummary } from "@/lib/source-view"
import { emptySeverityCounts, getAlertSeverityTier, type SeverityTier } from "@/lib/severity"

const TIER_RANK: Record<SeverityTier, number> = { critical: 0, high: 1, medium: 2, low: 3, na: 4 }

/**
 * Open alerts counted as findings (lib/count-unit.ts): the summary over all of them, and the
 * findings per asset by tier, each at its most severe alert's tier.
 */
async function findingCounts(where: object): Promise<{ summary: Record<string, number>; kevCount: number; byAsset: Record<string, SeverityCounts> }> {
  const alerts = await prisma.alert.findMany({
    where: { ...where, status: { in: ["open", "in_progress"] } },
    select: { assetId: true, findingKey: true, packageName: true, sourcePackage: true, severity: true, cvssScore: true, isKev: true },
  })
  const { summary, kevCount } = findingSummary(alerts)
  const tierOf = new Map<string, { assetId: string; tier: SeverityTier }>()
  alerts.forEach((a, i) => {
    const key = a.findingKey ?? `alone:${i}`
    const tier = getAlertSeverityTier(a.severity, a.cvssScore)
    const found = tierOf.get(key)
    if (!found || TIER_RANK[tier] < TIER_RANK[found.tier]) tierOf.set(key, { assetId: a.assetId, tier })
  })
  const byAsset: Record<string, SeverityCounts> = {}
  for (const { assetId, tier } of tierOf.values()) (byAsset[assetId] ??= emptySeverityCounts())[tier]++
  return { summary, kevCount, byAsset }
}

export const GET = withApiErrorHandling("tags.get", async (
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const { id } = await params
  const tag = await prisma.tag.findUnique({
    where: { id },
    include: {
      assetTags: { include: { asset: { select: { id: true, name: true, hostname: true, assetType: true } } } },
      packageTags: true,
    },
  })
  if (!tag) return NextResponse.json({ error: "Not found" }, { status: 404 })

  // The unit to count in (lib/count-unit.ts): `?unit=`, else the user's own.
  const unit = parseCountUnit(req.nextUrl.searchParams.get("unit") ?? req.cookies.get(COUNT_UNIT_COOKIE)?.value)

  // Alert aggregation
  let alertSummary: Record<string, number> = {}
  let kevCount = 0
  if (tag.type === "asset") {
    const assetIds = tag.assetTags.map(at => at.assetId)
    const alerts = await prisma.alert.groupBy({
      by: ["severity", "cvssScore"],
      where: { assetId: { in: assetIds }, status: { in: ["open", "in_progress"] } },
      _count: { id: true },
    })
    alertSummary = buildAlertSummary(alerts)
    kevCount = await prisma.alert.count({
      where: { assetId: { in: assetIds }, status: { in: ["open", "in_progress"] }, isKev: true },
    })
  } else {
    const packageNames = tag.packageTags.map(pt => pt.packageName)
    const alerts = await prisma.alert.groupBy({
      by: ["severity", "cvssScore"],
      where: { packageName: { in: packageNames }, status: { in: ["open", "in_progress"] } },
      _count: { id: true },
    })
    alertSummary = buildAlertSummary(alerts)
    kevCount = await prisma.alert.count({
      where: { packageName: { in: packageNames }, status: { in: ["open", "in_progress"] }, isKev: true },
    })
  }

  // Open alerts per asset, split by severity tier. Tiered the same way as
  // alertSummary above, so a tag's per-asset badges add up to its summary.
  let assetAlertSeverities: Record<string, SeverityCounts> = {}
  if (unit === "source") {
    // By source package: the binary packages of one source, version and vulnerability once.
    // The per-package rows of a package tag count that package's own alerts either way.
    const scope = tag.type === "asset"
      ? { assetId: { in: tag.assetTags.map(at => at.assetId) } }
      : { packageName: { in: tag.packageTags.map(pt => pt.packageName) } }
    const counted = await findingCounts(scope)
    alertSummary = counted.summary
    kevCount = counted.kevCount
    if (tag.type === "asset") assetAlertSeverities = counted.byAsset
  } else if (tag.type === "asset") {
    const openAlerts = await prisma.alert.findMany({
      where: { assetId: { in: tag.assetTags.map(at => at.assetId) }, status: { in: ["open", "in_progress"] } },
      select: { assetId: true, severity: true, cvssScore: true },
    })
    assetAlertSeverities = Object.fromEntries(countSeverityByKey(openAlerts, a => a.assetId))
  }

  // Open alerts per package name, split by severity tier (same rule as above)
  let packageAlertSeverities: Record<string, SeverityCounts> = {}
  // Ecosystem per package name (first match)
  let packageEcosystems: Record<string, string> = {}
  // Assets the package is installed on now, by package name; an asset with several
  // versions of it counts once.
  let packageAssets: Record<string, { id: string; name: string }[]> = {}
  if (tag.type === "package") {
    const packageNames = tag.packageTags.map(pt => pt.packageName)
    const openAlerts = await prisma.alert.findMany({
      where: { packageName: { in: packageNames }, status: { in: ["open", "in_progress"] } },
      select: { packageName: true, severity: true, cvssScore: true },
    })
    packageAlertSeverities = Object.fromEntries(countSeverityByKey(openAlerts, a => a.packageName))

    const pkgs = await prisma.package.findMany({
      where: { name: { in: packageNames } },
      select: { name: true, ecosystem: true },
      distinct: ["name"],
    })
    packageEcosystems = Object.fromEntries(pkgs.map(p => [p.name, p.ecosystem ?? ""]))

    const installed = await prisma.package.findMany({
      where: { name: { in: packageNames } },
      select: { name: true, asset: { select: { id: true, name: true } } },
    })
    const byName = new Map<string, Map<string, { id: string; name: string }>>()
    for (const p of installed) {
      if (!byName.has(p.name)) byName.set(p.name, new Map())
      byName.get(p.name)!.set(p.asset.id, p.asset)
    }
    packageAssets = Object.fromEntries(
      [...byName].map(([name, assets]) => [
        name,
        [...assets.values()].sort((a, b) => a.name.localeCompare(b.name)),
      ]),
    )
  }

  return NextResponse.json({ ...tag, alertSummary, kevCount, assetAlertSeverities, packageAlertSeverities, packageEcosystems, packageAssets })
})

export const PATCH = withApiErrorHandling("tags.update", async (
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const gate = await requireWriter("tags.update")
  if ("response" in gate) return gate.response
  const { session } = gate

  const { id } = await params
  const existing = await prisma.tag.findUnique({ where: { id }, select: { isDefault: true } })
  if (!existing) return NextResponse.json({ error: "Not found" }, { status: 404 })
  if (existing.isDefault) return NextResponse.json({ error: "Default tags cannot be modified" }, { status: 403 })

  const { name, color, description } = await readJsonBody(req)

  try {
    const tag = await prisma.tag.update({
      where: { id },
      data: {
        ...(name !== undefined && { name }),
        ...(color !== undefined && { color }),
        ...(description !== undefined && { description }),
      },
    })
    return NextResponse.json(tag)
  } catch {
    return NextResponse.json({ error: "Tag name already exists" }, { status: 409 })
  }
})

export const DELETE = withApiErrorHandling("tags.delete", async (
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const gate = await requireWriter("tags.delete")
  if ("response" in gate) return gate.response
  const { session } = gate

  const { id } = await params
  const tag = await prisma.tag.findUnique({ where: { id }, select: { isDefault: true } })
  if (!tag) return NextResponse.json({ error: "Not found" }, { status: 404 })
  if (tag.isDefault) return NextResponse.json({ error: "Default tags cannot be deleted" }, { status: 403 })

  await prisma.tag.delete({ where: { id } })
  return new NextResponse(null, { status: 204 })
})

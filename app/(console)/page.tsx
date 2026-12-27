import { prisma } from "@/lib/db"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import { Server, Bell, ShieldAlert, CheckCircle2, Package, Info } from "lucide-react"
import { TagKindIcon } from "@/components/tags/tag-badge"
import { FaTriangleExclamation } from "react-icons/fa6"
import Link from "next/link"
import { AlertsTrend, type AlertsTrendData } from "@/components/dashboard/alerts-trend"
import { TopAssetsChart, type AssetBarData } from "@/components/dashboard/top-assets-chart"
import { TopPackagesChart } from "@/components/dashboard/top-packages-chart"
import { AlertList } from "@/components/dashboard/alert-list"
import { TagSeverityDonut } from "@/components/dashboard/tag-severity-donut"
import { groupAssetsByPackageVersion, packageVersionKey } from "@/lib/package-assets"
import { SeverityDonut } from "@/components/dashboard/severity-donut"
import { StatusDonut } from "@/components/dashboard/status-donut"
import { MttrChart, type MttrBarData } from "@/components/dashboard/mttr-chart"
import { CriticalPackagesCard } from "@/components/dashboard/critical-packages-card"
import { ProductionAssetsCard } from "@/components/dashboard/production-assets-card"
import { DashboardTabs, DASHBOARD_TABS } from "@/components/dashboard/dashboard-tabs"
import { SlaSeverityChart, type SlaSeverityBarData } from "@/components/dashboard/sla-severity-chart"
import { emptySeverityCounts, getAlertSeverityTier, type SeverityCounts } from "@/lib/severity"
import { ScanHealthNotice } from "@/components/dashboard/scan-health-notice"
import { activeAlertsByAsset, activeKevByAsset, activeSeverityForAssets, dashboardSummary, topPackages } from "@/lib/dashboard-data"
import { readCountUnit } from "@/lib/count-unit-server"
import { countUnitNote, type CountUnit } from "@/lib/count-unit"
import { CountUnitToggle } from "@/components/count-unit/count-unit-toggle"
import { connection } from "next/server"
import { loadSlaConfig } from "@/lib/sla-dates"

// ── helpers ──────────────────────────────────────────────────────────────────

function getMonday(date: Date): Date {
  const d = new Date(date)
  const day = d.getDay()
  const diff = day === 0 ? -6 : 1 - day
  d.setDate(d.getDate() + diff)
  d.setHours(0, 0, 0, 0)
  return d
}

function weekStarts(): Date[] {
  const currentMonday = getMonday(new Date())
  return Array.from({ length: 8 }, (_, i) => {
    const start = new Date(currentMonday)
    start.setDate(start.getDate() - (7 - i) * 7)
    return start
  })
}

// ── data fetching ─────────────────────────────────────────────────────────────

/**
 * Keeps the first alert of each finding (lib/count-unit.ts), in order, up to `take`, when
 * counting by source: a kernel CVE would otherwise fill a list of ten with its seven binaries.
 */
function onePerFinding<A extends { findingKey: string | null; id: string }>(alerts: A[], unit: CountUnit, take: number): A[] {
  if (unit === "binary") return alerts.slice(0, take)
  const seen = new Set<string>()
  return alerts.filter((a) => {
    const key = a.findingKey ?? a.id
    if (seen.has(key)) return false
    seen.add(key)
    return true
  }).slice(0, take)
}

// Enough rows to find ten findings among, when one finding has several binary packages.
const LIST_FETCH = 100

async function tagAssetIds(name: string): Promise<string[]> {
  return (await prisma.asset.findMany({ where: { assetTags: { some: { tag: { name } } } }, select: { id: true } })).map((a) => a.id)
}

async function getDashboardData(unit: CountUnit) {
  const starts = weekStarts()
  const [internetFacingIds, missionCriticalIds] = await Promise.all([tagAssetIds("Internet Facing"), tagAssetIds("Mission Critical")])

  const [
    totalAssets,
    summary,
    recentAlertRows,
    activeByAsset,
    topPkgGroups,
    kevAlertRows,
    totalPackages,
    allTags,
    slaConfig,
  ] = await Promise.all([
    prisma.asset.count(),
    // Totals, statuses, SLA, the weekly trends and the time to resolve, in one pass
    dashboardSummary(unit, starts),
    prisma.alert.findMany({
      take: unit === "binary" ? 10 : LIST_FETCH,
      orderBy: { detectedAt: "desc" },
      include: { asset: { select: { id: true, name: true, hostname: true } } },
    }),
    // B1 top assets, the tiers of every open alert, and every asset's (for the tag cards)
    activeAlertsByAsset(10, unit),
    // B2 top packages (source packages when counting by source)
    topPackages(unit),
    // B3 KEV
    prisma.alert.findMany({
      where: { isKev: true, status: { in: ["open", "in_progress"] } },
      include: { asset: { select: { id: true, name: true, hostname: true } } },
      // Newest first; the more severe one first among alerts found together.
      orderBy: [{ detectedAt: "desc" }, { cvssScore: "desc" }],
      take: unit === "binary" ? 10 : LIST_FETCH,
    }),
    // stats
    prisma.package.count(),
    // All tags for Tags tab (default tags first, then alphabetical)
    prisma.tag.findMany({
      orderBy: [{ isDefault: "desc" }, { name: "asc" }],
      select: { id: true, name: true, type: true, color: true, isDefault: true },
    }),
    loadSlaConfig(),
  ])
  const { total: totalAlerts, open: openAlerts, kev: kevCount } = summary.totals
  // C1 / C2: the Internet Facing and Mission Critical tiers, summed from the per-asset counts
  // (an alert, or a finding, belongs to one asset).
  const severityOf = (assetIds: string[]): SeverityCounts => {
    const sum = emptySeverityCounts()
    for (const id of assetIds) {
      const c = activeByAsset.byAsset.get(id)
      if (c) for (const t of Object.keys(sum) as (keyof SeverityCounts)[]) sum[t] += c[t]
    }
    return sum
  }
  const internetFacingSeverity = severityOf(internetFacingIds)
  const missionCriticalSeverity = severityOf(missionCriticalIds)
  const bodMode = slaConfig.mode === "bod_26_04"
  const slaSeverityData = summary.sla.map((s) => s.status === "Unscored" && bodMode ? { ...s, status: "Upgrade" as const } : s)
  const mttrData = summary.mttr
  const recentAlerts = onePerFinding(recentAlertRows, unit, 10)
  const kevAlerts = onePerFinding(kevAlertRows, unit, 10)

  const trendData: AlertsTrendData[] = starts.map((s, i) => ({
    week: s.toLocaleDateString(undefined, { month: "short", day: "numeric" }),
    opened: summary.openedPerWeek[i],
    resolved: summary.resolvedPerWeek[i],
  }))
  const topAssetsData: AssetBarData[] = activeByAsset.topAssets
  const topPackagesData = topPkgGroups
  // Reuses the same open/in_progress alert set already fetched for Top Vulnerable Assets,
  // and so does the Critical stat card: the same tier, from the same alerts.
  const overallSeverity = activeByAsset.overall
  const criticalAlerts = overallSeverity.critical
  const statusBreakdown = summary.statusBreakdown

  // ── Tags tab: fetch all asset/package relationships for every tag ─────────
  const assetTagIds = allTags.filter((t) => t.type === "asset").map((t) => t.id)
  const packageTagIds = allTags.filter((t) => t.type === "package").map((t) => t.id)

  const [assetTagRecords, packageTagRecords] = await Promise.all([
    prisma.assetTag.findMany({
      where: { tagId: { in: assetTagIds } },
      select: { tagId: true, asset: { select: { id: true, name: true, hostname: true, assetType: true } } },
    }),
    prisma.packageTag.findMany({
      where: { tagId: { in: packageTagIds } },
      select: { tagId: true, packageName: true },
    }),
  ])

  // Group by tagId
  const assetsByTagId = new Map<string, { id: string; name: string; hostname: string; assetType: string }[]>()
  for (const r of assetTagRecords) {
    if (!assetsByTagId.has(r.tagId)) assetsByTagId.set(r.tagId, [])
    assetsByTagId.get(r.tagId)!.push(r.asset)
  }
  const pkgNamesByTagId = new Map<string, string[]>()
  for (const r of packageTagRecords) {
    if (!pkgNamesByTagId.has(r.tagId)) pkgNamesByTagId.set(r.tagId, [])
    pkgNamesByTagId.get(r.tagId)!.push(r.packageName)
  }

  const allTaggedAssetIds = [...new Set(assetTagRecords.map((r) => r.asset.id))]
  const allTaggedPkgNames = [...new Set(packageTagRecords.map((r) => r.packageName))]

  const since24h = new Date(Date.now() - 24 * 60 * 60 * 1000)
  const activeStatus = ["open", "in_progress"]

  const [
    assetMaxCvss, assetSev24h, assetKevMap,
    pkgInstalls,
    pkgMaxCvss, pkgSevAll, pkgSev24h, pkgKev,
  ] = await Promise.all([
    prisma.alert.groupBy({
      by: ["assetId"], _max: { cvssScore: true },
      where: { assetId: { in: allTaggedAssetIds }, status: { in: activeStatus } },
    }),
    activeSeverityForAssets(unit, allTaggedAssetIds, since24h),
    activeKevByAsset(unit, allTaggedAssetIds),
    // Every install of a tagged package, to list the versions and the assets each is on.
    prisma.package.findMany({
      where: { name: { in: allTaggedPkgNames } },
      select: { name: true, version: true, asset: { select: { id: true, name: true } } },
    }),
    prisma.alert.groupBy({
      by: ["packageName", "packageVersion"], _max: { cvssScore: true },
      where: { packageName: { in: allTaggedPkgNames }, status: { in: activeStatus } },
    }),
    prisma.alert.groupBy({
      by: ["packageName", "packageVersion", "severity", "cvssScore"], _count: { id: true },
      where: { packageName: { in: allTaggedPkgNames }, status: { in: activeStatus } },
    }),
    prisma.alert.groupBy({
      by: ["packageName", "packageVersion", "severity", "cvssScore"], _count: { id: true },
      where: { packageName: { in: allTaggedPkgNames }, status: { in: activeStatus }, detectedAt: { gte: since24h } },
    }),
    prisma.alert.groupBy({
      by: ["packageName", "packageVersion"], _count: { id: true },
      where: { packageName: { in: allTaggedPkgNames }, status: { in: activeStatus }, isKev: true },
    }),
  ])

  const pkgAssetsMap = groupAssetsByPackageVersion(pkgInstalls)
  // One row per package name and version, as the cards are.
  const pkgRecords = [...new Map(pkgInstalls.map((p) => [packageVersionKey(p.name, p.version), p])).values()]

  type TagSeverityCounts = { critical: number; high: number; medium: number; low: number; unknown: number }

  // Rows are grouped by (severity, cvssScore) so each can be tiered by
  // getAlertSeverityTier, the same as every other severity count in the app.
  function buildSeverityCounts(rows: ({ severity: string | null; cvssScore: number | null } & { _count?: { id?: number } | number })[]): TagSeverityCounts {
    const c = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }
    for (const r of rows) {
      const cnt = typeof r._count === "number" ? r._count : (r._count?.id ?? 0)
      const tier = getAlertSeverityTier(r.severity, r.cvssScore)
      c[tier === "na" ? "unknown" : tier] += cnt
    }
    return c
  }

  const assetMaxCvssMap = new Map(assetMaxCvss.map((g) => [g.assetId, g._max?.cvssScore ?? null]))
  const tagCounts = (c: SeverityCounts | undefined): TagSeverityCounts =>
    c ? { critical: c.critical, high: c.high, medium: c.medium, low: c.low, unknown: c.na } : { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }

  function buildAssetItems(assets: { id: string; name: string; hostname: string; assetType: string }[]) {
    return assets
      .map((a) => ({
        id: a.id, name: a.name, hostname: a.hostname, assetType: a.assetType,
        maxCvss: assetMaxCvssMap.get(a.id) ?? null,
        severityAll: tagCounts(activeByAsset.byAsset.get(a.id)),
        severity24h: tagCounts(assetSev24h.get(a.id)),
        kevCount: assetKevMap.get(a.id) ?? 0,
      }))
      .sort((a, b) => (b.maxCvss ?? -1) - (a.maxCvss ?? -1))
  }

  const pkgMaxCvssMap = new Map(pkgMaxCvss.map((g) => [`${g.packageName}@${g.packageVersion}`, g._max?.cvssScore ?? null]))
  const pkgKevMap = new Map(pkgKev.map((g) => [`${g.packageName}@${g.packageVersion}`, (g._count as { id: number }).id]))

  function buildPackageItems(packageNames: string[]) {
    return pkgRecords
      .filter((p) => packageNames.includes(p.name))
      .map((pkg) => {
        const key = `${pkg.name}@${pkg.version}`
        return {
          packageName: pkg.name, packageVersion: pkg.version,
          maxCvss: pkgMaxCvssMap.get(key) ?? null,
          severityAll: buildSeverityCounts(pkgSevAll.filter((r) => r.packageName === pkg.name && r.packageVersion === pkg.version)),
          severity24h: buildSeverityCounts(pkgSev24h.filter((r) => r.packageName === pkg.name && r.packageVersion === pkg.version)),
          kevCount: pkgKevMap.get(key) ?? 0,
          assets: pkgAssetsMap.get(packageVersionKey(pkg.name, pkg.version)) ?? [],
        }
      })
      .sort((a, b) => (b.maxCvss ?? -1) - (a.maxCvss ?? -1))
  }

  const tagData = allTags.map((tag) => ({
    id: tag.id,
    name: tag.name,
    type: tag.type,
    color: tag.color,
    isDefault: tag.isDefault,
    assets: tag.type === "asset" ? buildAssetItems(assetsByTagId.get(tag.id) ?? []) : undefined,
    packages: tag.type === "package" ? buildPackageItems([...new Set(pkgNamesByTagId.get(tag.id) ?? [])]) : undefined,
  }))

  return {
    totalAssets,
    totalAlerts,
    openAlerts,
    criticalAlerts,
    recentAlerts,
    trendData,
    topAssetsData,
    topPackagesData,
    kevAlerts,
    internetFacingSeverity,
    missionCriticalSeverity,
    totalPackages,
    kevCount,
    tagData,
    // The instant the tag cards' "24h" counts began, for the links behind those rows.
    since24h: since24h.toISOString(),
    slaSeverityData,
    bodMode,
    overallSeverity,
    statusBreakdown,
    mttrData,
  }
}

// ── page ──────────────────────────────────────────────────────────────────────

export default async function DashboardPage({
  searchParams,
}: {
  searchParams: Promise<{ [key: string]: string | string[] | undefined }>
}) {
  const { tab } = await searchParams
  const initialTab = typeof tab === "string" && (DASHBOARD_TABS as readonly string[]).includes(tab) ? tab : "overview"
  // Rendered per request: the console's sign-in check is in the layout, which renders
  // beside this page, so without this the build tried to prerender it and ran its queries
  // with no database (prisma:error in every image build).
  await connection()
  const unit = await readCountUnit()
  const {
    totalAssets,
    totalAlerts,
    openAlerts,
    criticalAlerts,
    recentAlerts,
    trendData,
    topAssetsData,
    topPackagesData,
    kevAlerts,
    internetFacingSeverity,
    missionCriticalSeverity,
    totalPackages,
    kevCount,
    tagData,
    since24h,
    slaSeverityData,
    bodMode,
    overallSeverity,
    statusBreakdown,
    mttrData,
  } = await getDashboardData(unit)

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-bold">Dashboard</h1>
        <div className="flex items-center gap-2">
          <span className="text-xs text-muted-foreground" title={countUnitNote(unit)}>Count alerts by</span>
          <CountUnitToggle unit={unit} />
        </div>
      </div>
      <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
        <Info className="h-3.5 w-3.5 shrink-0" />
        {countUnitNote(unit)}
      </p>

      <ScanHealthNotice />

      <DashboardTabs
        initialTab={initialTab}
        tagsContent={
          <>
          <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <Info className="h-3.5 w-3.5 shrink-0" />
            Each vulnerability count shows open and in-progress alerts only.
          </p>
          {tagData.map(({ id, name, type, color, isDefault, assets, packages }) => (
            <Card key={id}>
              <CardHeader className="pb-2">
                <CardTitle className="flex items-center gap-2 text-lg font-medium">
                  <span className="shrink-0 [&>svg]:size-5" style={color ? { color } : undefined}>
                    <TagKindIcon name={name} isDefault={isDefault} />
                  </span>
                  {name}
                </CardTitle>
              </CardHeader>
              <CardContent>
                {type === "package" && <CriticalPackagesCard packages={packages ?? []} since24h={since24h} />}
                {type === "asset" && <ProductionAssetsCard assets={assets ?? []} since24h={since24h} />}
              </CardContent>
            </Card>
          ))}
          </>
        }
        overviewContent={<>
        {/* Stats */}
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-6">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">Total Assets</CardTitle>
            <Server className="h-5 w-5 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold">{totalAssets}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">Total Packages</CardTitle>
            <Package className="h-5 w-5 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold">{totalPackages}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">Total Alerts</CardTitle>
            <Bell className="h-5 w-5 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold">{totalAlerts}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">Open Alerts</CardTitle>
            <ShieldAlert className="h-5 w-5 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold">{openAlerts}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">Critical Alerts</CardTitle>
            <CheckCircle2 className="h-5 w-5 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold text-destructive">{criticalAlerts}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">KEV Alerts</CardTitle>
            <FaTriangleExclamation className="h-5 w-5 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold text-destructive">{kevCount}</div>
          </CardContent>
        </Card>
      </div>

      {/* Charts row 1: SLA + MTTR + overall severity + status breakdown */}
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-1.5 text-sm font-medium">
              SLA Status by Severity
              <TooltipProvider>
                <Tooltip>
                  <TooltipTrigger render={
                    <button type="button" className="text-muted-foreground hover:text-foreground transition-colors">
                      <Info className="h-4.5 w-4.5" />
                    </button>
                  } />
                  <TooltipContent side="right" className="flex flex-col items-start gap-1 max-w-xs text-left">
                    <p>{bodMode ? "Deadlines follow CISA's BOD 26-04 (Settings → SLA)." : "The deadline for each severity is set in Settings → SLA."} The groups below are fixed.</p>
                    <p><strong>Overdue</strong>: past the deadline</p>
                    <p><strong>Urgent</strong>: due within 24 hours</p>
                    <p><strong>Warning</strong>: due within 7 days</p>
                    <p><strong>OK</strong>: more than 7 days remaining</p>
                    {bodMode
                      ? <p><strong>Upgrade</strong>: no deadline, fixed at the next upgrade</p>
                      : <p><strong>Unscored</strong>: no severity rating (or CVSS 0.0), so no deadline</p>}
                  </TooltipContent>
                </Tooltip>
              </TooltipProvider>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <SlaSeverityChart data={slaSeverityData} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-1.5 text-sm font-medium">
              MTTR (Mean Time to Resolve)
              <TooltipProvider>
                <Tooltip>
                  <TooltipTrigger render={
                    <button type="button" className="text-muted-foreground hover:text-foreground transition-colors">
                      <Info className="h-4.5 w-4.5" />
                    </button>
                  } />
                  <TooltipContent side="right" className="max-w-xs text-left">
                    <p>Average days from detection to resolution for resolved alerts, by severity. Alerts a scan closed without a fix (excluded package, inactive kernel, no longer reported by heretix-api) are not counted.</p>
                  </TooltipContent>
                </Tooltip>
              </TooltipProvider>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <MttrChart data={mttrData} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium">Alert Severity Distribution</CardTitle>
          </CardHeader>
          <CardContent>
            <SeverityDonut {...overallSeverity} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium">Alert Status Breakdown</CardTitle>
          </CardHeader>
          <CardContent>
            <StatusDonut data={statusBreakdown} />
          </CardContent>
        </Card>
      </div>

      {/* Charts row 2: Top assets + tag severity + top packages */}
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium">Top Vulnerable Assets</CardTitle>
          </CardHeader>
          <CardContent>
            <TopAssetsChart data={topAssetsData} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-sm font-medium">
              <span className="shrink-0 [&>svg]:size-4" style={{ color: "#dc2626" }}>
                <TagKindIcon name="Internet Facing" isDefault />
              </span>
              Internet Facing Severity
            </CardTitle>
          </CardHeader>
          <CardContent>
            <TagSeverityDonut {...internetFacingSeverity} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-sm font-medium">
              <span className="shrink-0 [&>svg]:size-4" style={{ color: "#ca8a04" }}>
                <TagKindIcon name="Mission Critical" isDefault />
              </span>
              Mission Critical Severity
            </CardTitle>
          </CardHeader>
          <CardContent>
            <TagSeverityDonut {...missionCriticalSeverity} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium">Top Vulnerable Packages</CardTitle>
          </CardHeader>
          <CardContent>
            <TopPackagesChart data={topPackagesData} />
          </CardContent>
        </Card>
      </div>

      {/* New vs Resolved alerts trend */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm font-medium">New vs Resolved Alerts (8 weeks)</CardTitle>
          <p className="text-xs text-muted-foreground">Resolved counts alerts closed by an update or by a person, not those a scan closed without a fix.</p>
        </CardHeader>
        <CardContent>
          <AlertsTrend data={trendData} />
        </CardContent>
      </Card>

      {/* B3: KEV Alerts + Recent Alerts, one list layout */}
      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">KEV Alerts (Known Exploited)</CardTitle>
          </CardHeader>
          <CardContent>
            <AlertList alerts={kevAlerts} total={kevCount} emptyText="No KEV alerts found." viewAllHref="/alerts?kev=1" viewAllLabel="View all KEV alerts" />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Recent Alerts</CardTitle>
          </CardHeader>
          <CardContent>
            <AlertList alerts={recentAlerts} total={totalAlerts} emptyText="No alerts yet." viewAllHref="/alerts" viewAllLabel="View all alerts" />
          </CardContent>
        </Card>
      </div>
        </>}
      />
    </div>
  )
}

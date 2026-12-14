import { auth } from "@/lib/auth"
import { TeamBadge } from "@/components/teams/team-badge"
import { parseNoData, parseUnknownBuilds, splitNoData } from "@/lib/no-data"
import { prisma } from "@/lib/db"
import { notFound } from "next/navigation"
import { Button } from "@/components/ui/button"
import { OSIcon } from "@/components/assets/os-icon"
import { AssetTypeBadge } from "@/components/assets/asset-type-badge"
import { buttonVariants } from "@/components/ui/button-variants"
import { cn } from "@/lib/utils"
import { Bell, FileDown, FileJson } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { TagBadge } from "@/components/tags/tag-badge"
import { EditTagsPopover } from "./edit-tags-popover"
import Link from "next/link"
import { ScanButton } from "./scan-button"
import { getScanStatuses } from "@/lib/scan-status"
import { ImportVexButton } from "./import-vex-button"
import { EditAssetDialog } from "./edit-asset-dialog"
import { DeleteAssetButton } from "./delete-asset-button"
import { AddPackageDialog } from "./add-package-dialog"
import { PackagesView } from "./source-packages-table"
import { AlertSummaryBlock, AlertViewProvider, AlertViewToggle, OpenAlertsButton } from "@/components/assets/alert-view"
import { readCountUnit } from "@/lib/count-unit-server"
import { findingSummary, findingsBySource, sourceOfAlert } from "@/lib/source-view"
import { countFixSources, countFixSourcesByFinding, distroName } from "@/lib/fix-source"
import { ScanHistoryModal } from "./scan-history-modal"
import { PackageHistoryModal } from "./package-history-modal"
import { DependencyGraphLoader } from "./dependency-graph-loader"
import { RemediationTab } from "./remediation-tab"
import { WriteGate, WriteModeProvider } from "@/components/access/write-gate"
import { assetWriteMode } from "@/lib/write-mode"
import { canWrite } from "@/lib/permissions"
import { TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs"
import { UrlTabs } from "@/components/ui/url-tabs"
import { buildAlertSummary, type AlertSummary } from "@/components/alerts/alert-summary-badges"
import { countSeverityByKey, emptySeverityCounts } from "@/lib/severity"
import { cutExplanation, cutLabel } from "@/lib/findings-cut"
import { ServicesTab } from "./services-tab"
import { DOMAIN_CONTROLLER_FEATURE, isDomainController } from "@/lib/windows-roles"
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb"

// Tabs a link can open (?tab=), as an alert's Dependents tab does; ?focus= picks the
// package the Dependency Graph starts from.
const LINKABLE_TABS = ["remediation", "services", "packages", "graph"] as const

export default async function AssetDetailPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>
  searchParams: Promise<{ [key: string]: string | string[] | undefined }>
}) {
  const { id } = await params
  const query = await searchParams
  const tabParam = typeof query.tab === "string" ? query.tab : null
  const focusParam = typeof query.focus === "string" ? query.focus : null
  const session = await auth()
  // Only an admin assigns an asset to a team, so only an admin needs the list to pick from.
  const teams = session?.user.role === "admin"
    ? await prisma.team.findMany({ orderBy: { name: "asc" }, select: { id: true, name: true } })
    : []
  const asset = await prisma.asset.findUnique({
    where: { id },
    include: {
      team: { select: { id: true, name: true } },
      // rawVersion/deps aren't used on this page (the dependency graph
      // fetches its own data separately) — select only what
      // packagesWithAlerts/PackagesTable actually read.
      packages: {
        select: {
          id: true,
          name: true,
          version: true,
          ecosystem: true,
          source: true,
          location: true,
          cpe: true,
          direct: true,
          scope: true,
          category: true,
          sourcePackage: true,
          licenses: true,
          windowsFeatures: true,
          inUse: true,
          usedBy: true,
          needsRestart: true,
          restartNeededBy: true,
          findingsCut: true,
          findingsMatched: true,
          findingsReturned: true,
        },
      },
      _count: { select: { alerts: true } },
      scanJobs: { orderBy: { createdAt: "desc" }, take: 5 },
      packageHistories: { orderBy: { changedAt: "desc" }, take: 50 },
      assetTags: {
        include: { tag: { select: { id: true, name: true, color: true, description: true, isDefault: true } } },
      },
    },
  })
  if (!asset) notFound()
  // Whether this user changes this asset: its controls are shown, locked with the reason, or hidden.
  const write = await assetWriteMode(session?.user, asset)
  // An asset with no team is changed by any operator. Said once teams are in use, so it does not
  // read like a team's asset; without teams every asset is like this and there is nothing to say.
  const teamsInUse = teams.length > 0 || (await prisma.team.count()) > 0
  const scanStatus = (await getScanStatuses(asset.id)).get(asset.id)

  const openAlerts = await prisma.alert.count({
    where: { assetId: id, status: { in: ["open", "in_progress"] } },
  })

  const severityCounts = await prisma.alert.groupBy({
    by: ["severity", "cvssScore"],
    where: { assetId: id, status: { in: ["open", "in_progress"] } },
    _count: { id: true },
  })
  const alertSummary: AlertSummary = buildAlertSummary(severityCounts)

  const kevCount = await prisma.alert.count({
    where: { assetId: id, status: { in: ["open", "in_progress"] }, isKev: true },
  })

  // Mirrors the exporter: accepted_risk stays internal, so it does not enable the button.
  const vexCount = await prisma.alert.count({
    where: {
      assetId: id,
      status: "ignored",
      OR: [{ ignoreReason: "false_positive" }, { vexJustification: { not: null } }],
    },
  })

  // Grouped by version as well as name: RPM-style packages routinely keep several
  // installed versions side by side (e.g. old kernel builds left in place after an
  // upgrade), and each is a distinct Package row with its own alerts. Grouping by
  // name alone summed every version's alerts onto each row.
  // Restricted to open/in_progress to match both the per-severity badges beside
  // it and the Alerts page this column links to, which filters to those two by
  // default — an unfiltered count would promise rows the link doesn't show.
  // Bucketed in memory rather than grouped in SQL because the severity split is
  // needed per package; tiered by getAlertSeverityTier so these agree with the
  // Open Alert Summary block on this same page.
  const alertRows = await prisma.alert.findMany({
    where: { assetId: id, status: { in: ["open", "in_progress"] } },
    select: {
      packageName: true, packageVersion: true, severity: true, cvssScore: true, findingKey: true, sourcePackage: true, isKev: true,
      ecosystem: true, fixedVersion: true, distroAdvisory: true,
    },
  })
  // The same alerts counted as findings, for the source view (lib/source-view.ts).
  const sourceFindings = findingsBySource(alertRows)
  const sourceSummary = findingSummary(alertRows)
  const pkgAlertMap = countSeverityByKey(alertRows, (a) => `${a.packageName}::${a.packageVersion}`)
  // AlmaLinux / Rocky Linux: whose advisory each fix rests on (lib/fix-source.ts), per package
  // and, counted as findings, per source package. Empty for any other asset.
  const pkgFixSources = countFixSources(alertRows, (a) => `${a.packageName}::${a.packageVersion}`)
  const sourceFixSources = countFixSourcesByFinding(alertRows, sourceOfAlert)
  const fixSourceEcosystem = alertRows.find((a) => distroName(a.ecosystem))?.ecosystem
  const fixSources = fixSourceEcosystem && sourceFixSources.size > 0
    ? { counts: Object.fromEntries(sourceFixSources), ecosystem: fixSourceEcosystem }
    : undefined
  // The Services tab needs heretix-cli's runtime facts (read from /proc on a host);
  // an image, another scanner's SBOM or an older one has none.
  const hasRuntimeFacts = asset.packages.some(p => p.inUse !== null)
  const initialTab = (LINKABLE_TABS as readonly string[]).includes(tabParam ?? "") && !(tabParam === "services" && !hasRuntimeFacts)
    ? tabParam!
    : "remediation"
  const packagesWithAlerts = asset.packages.map(p => {
    const s = pkgAlertMap.get(`${p.name}::${p.version}`) ?? emptySeverityCounts()
    return {
      ...p,
      alertCount: s.critical + s.high + s.medium + s.low + s.na,
      alertSeverities: s,
      fixSources: pkgFixSources.get(`${p.name}::${p.version}`),
    }
  })

  // Packages heretix-api cut short: only their most severe findings are alerts.
  const cutPackages = asset.packages.filter((p) => p.findingsCut)
  const leftOutFindings = asset.scanJobs.find((j) => j.status === "completed")?.excludedFindings ?? 0

  // Ecosystems the latest completed scan found heretix-api has no data for.
  const { notLoaded: noDataEcosystems, notSearchable } = splitNoData(parseNoData(asset.scanJobs.find((j) => j.status === "completed")?.noDataEcosystems))
  // Builds the latest completed scan could not judge (heretix-api has no fix on record for their update).
  const unknownBuilds = parseUnknownBuilds(asset.scanJobs.find((j) => j.status === "completed")?.unknownBuilds)

  const tags = asset.assetTags
    .map((at) => at.tag)
    .sort((a, b) => a.name.localeCompare(b.name))

  const ecosystemCounts = new Map<string, number>()
  for (const p of asset.packages) {
    // A package added by hand without an ecosystem (a CPE entry) has "", which would be a blank
    // label; the packages table calls it "Other", so the card does too.
    const eco = p.ecosystem || "Other"
    ecosystemCounts.set(eco, (ecosystemCounts.get(eco) ?? 0) + 1)
  }
  const ecosystemBreakdown = [...ecosystemCounts.entries()].sort((a, b) => b[1] - a[1])

  return (
    <AlertViewProvider initial={await readCountUnit()}>
    <WriteModeProvider mode={write.mode} reason={write.reason}>
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
      <Breadcrumb>
        <BreadcrumbList>
          <BreadcrumbItem>
            <BreadcrumbLink href="/assets">Assets</BreadcrumbLink>
          </BreadcrumbItem>
          <BreadcrumbSeparator />
          <BreadcrumbItem>
            <BreadcrumbPage>{asset.name || asset.hostname}</BreadcrumbPage>
          </BreadcrumbItem>
        </BreadcrumbList>
      </Breadcrumb>
      <AlertViewToggle />
      </div>
      <div className="flex items-center justify-between">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-bold">{asset.name || asset.hostname}</h1>
            <AssetTypeBadge assetType={asset.assetType} />
            {isDomainController(asset.packages) && (
              <Badge
                variant="outline"
                className="border-violet-300 bg-violet-100 text-violet-800 dark:border-violet-700 dark:bg-violet-950 dark:text-violet-200"
                title={`The server has the ${DOMAIN_CONTROLLER_FEATURE} feature installed (Active Directory Domain Services).`}
              >
                Domain Controller
              </Badge>
            )}
          </div>
          {/* The hostname is what an import matches on, so it is always shown, even when it is also the name. */}
          <p className="mt-1 font-mono text-xs text-muted-foreground">{asset.hostname}</p>
          {asset.team && (
            <p className="mt-1 flex items-center gap-1.5 text-xs text-muted-foreground">
              Team <TeamBadge name={asset.team.name} />
            </p>
          )}
          {!asset.team && teamsInUse && (
            <p className="mt-1 text-xs text-sky-700 dark:text-sky-400">
              No team: any operator can change this asset.{" "}
              {session?.user.role === "admin"
                ? "Put it in a team from Edit or a team's page."
                : "An admin can put it in a team."}
            </p>
          )}
          {write.mode === "locked" && <p className="mt-2 text-sm text-amber-700 dark:text-amber-400">{write.reason}</p>}
        </div>
        <div className="flex items-center gap-2">
          <WriteGate>
            <EditAssetDialog asset={{ id: asset.id, name: asset.name, hostname: asset.hostname, assetType: asset.assetType, isManual: asset.osId === "manual", teamId: asset.teamId }} teams={teams} />
            <DeleteAssetButton assetId={asset.id} assetName={asset.name || asset.hostname} />
          </WriteGate>
          {/* A manually registered asset (network device, firewall) has no SBOM to update from. */}
          {asset.osId !== "manual" && write.mode === "edit" && (
            <Link href={`/assets/new?assetId=${id}`} className={cn(buttonVariants({ variant: "outline", size: "sm" }))}>
              <FileJson className="h-4 w-4" />
              Update from SBOM
            </Link>
          )}
          <a
            {...(vexCount > 0 ? { href: `/api/vex?assetId=${id}&download=true` } : {})}
            aria-disabled={vexCount === 0}
            title={vexCount === 0 ? "No ignored alerts with an exportable reason yet" : undefined}
            className={cn(
              buttonVariants({ variant: "outline", size: "sm" }),
              vexCount === 0 && "pointer-events-none opacity-50"
            )}
          >
            <FileDown className="h-4 w-4" />
            Export VEX
          </a>
          <WriteGate><ImportVexButton assetId={id} /></WriteGate>
          <OpenAlertsButton assetId={id} binary={openAlerts} source={sourceSummary.total} more={cutPackages.length > 0} />
          {/* A scan only re-reads the asset: anyone who changes anything may start one. */}
          {canWrite(session?.user.role) && <ScanButton assetId={id} />}
        </div>
      </div>

      {/* Info */}
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-5">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm text-muted-foreground">OS</CardTitle>
          </CardHeader>
          {/* A manually registered asset has no OS of its own to show; its product and version are Advisory packages. */}
          <CardContent className="flex items-center gap-2 text-sm">
            <OSIcon osId={asset.osId} osName={asset.osName} className="h-5 w-5" />
            {asset.osId === "manual" ? "Manual" : asset.osName}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm text-muted-foreground">Packages</CardTitle>
          </CardHeader>
          <CardContent className="flex items-center gap-5">
            <div className="text-2xl font-bold">{asset.packages.length}</div>
            {ecosystemBreakdown.length > 0 && (
              <div className="flex flex-col text-xs">
                {ecosystemBreakdown.map(([eco, count]) => (
                  <span key={eco} className="flex gap-2">
                    <span>{eco}</span>
                    <span>{count}</span>
                  </span>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2 flex flex-row items-center justify-between">
            <CardTitle className="text-sm text-muted-foreground">Tags</CardTitle>
            <WriteGate><EditTagsPopover assetId={id} assignedIds={tags.map((t) => t.id)} /></WriteGate>
          </CardHeader>
          <CardContent>
            {tags.length === 0 ? (
              <span className="text-sm text-muted-foreground">No tags assigned</span>
            ) : (
              <div className="flex gap-1 flex-wrap">
                {tags.map((tag) => (
                  <Link key={tag.id} href={`/tags/${tag.id}`} title={tag.description ?? undefined}>
                    <TagBadge tag={tag} className="hover:bg-accent" />
                  </Link>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm text-muted-foreground">Scanner</CardTitle>
          </CardHeader>
          <CardContent className="text-sm">
            {asset.sbomTool ?? "Unknown"}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardTitle className="text-sm text-muted-foreground">Last Scan</CardTitle>
              {asset.scanJobs.length > 0 && <ScanHistoryModal scanJobs={asset.scanJobs} />}
            </div>
          </CardHeader>
          <CardContent className="text-sm">
            {scanStatus?.lastSuccessAt ? new Date(scanStatus.lastSuccessAt).toLocaleString() : "Not scanned yet"}
            {scanStatus?.lastAttempt?.failed && (
              <p className="mt-1 text-xs text-destructive">
                The latest scan failed ({new Date(scanStatus.lastAttempt.at).toLocaleString()})
                {scanStatus.lastAttempt.error ? `: ${scanStatus.lastAttempt.error.slice(0, 160)}` : ""}.
                Alerts are as the last successful scan left them.
              </p>
            )}
          </CardContent>
        </Card>
      </div>

      {noDataEcosystems.length > 0 && (
        <div className="rounded-lg border border-amber-400 bg-amber-50 p-4 text-sm dark:border-amber-700 dark:bg-amber-950/40">
          <p className="font-medium text-amber-900 dark:text-amber-200">
            heretix-api has no vulnerability data for {noDataEcosystems.length === 1 ? "1 ecosystem" : `${noDataEcosystems.length} ecosystems`} of this asset
          </p>
          <p className="mt-1 text-xs text-amber-900/80 dark:text-amber-200/80">
            Having no alerts for these packages does not mean they are safe: nothing is loaded to check them against.
            Load the ecosystem in heretix-api (Dashboard, OSV Ecosystems), then scan this asset again. Their existing alerts are left open.
          </p>
          <ul className="mt-2 space-y-0.5 text-xs">
            {noDataEcosystems.map((n) => (
              <li key={n.ecosystem}>
                <span className="font-mono">{n.ecosystem}</span>
                <span className="ml-2 text-muted-foreground">{n.packages === 1 ? "1 package" : `${n.packages.toLocaleString()} packages`}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {unknownBuilds.length > 0 && (
        <div className="rounded-lg border border-amber-400 bg-amber-50 p-4 text-sm dark:border-amber-700 dark:bg-amber-950/40">
          <p className="font-medium text-amber-900 dark:text-amber-200">
            {unknownBuilds.length === 1 ? "1 build" : `${unknownBuilds.length} builds`} could not be checked
          </p>
          <p className="mt-1 text-xs text-amber-900/80 dark:text-amber-200/80">
            heretix-api has no fix on record for the update these builds belong to (for example an Exchange cumulative update that is out of support),
            so having no alerts for them does not mean they are safe. Their existing alerts are left open.
          </p>
          <ul className="mt-2 space-y-0.5 text-xs">
            {unknownBuilds.map((b) => (
              <li key={`${b.package}@${b.version}`}>
                <span className="font-mono">{b.package} {b.version}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {notSearchable.length > 0 && (
        <div className="rounded-lg border border-amber-400 bg-amber-50 p-4 text-sm dark:border-amber-700 dark:bg-amber-950/40">
          <p className="font-medium text-amber-900 dark:text-amber-200">
            {notSearchable.reduce((n, e) => n + e.packages, 0).toLocaleString()} {notSearchable.reduce((n, e) => n + e.packages, 0) === 1 ? "package was" : "packages were"} not scanned
          </p>
          <p className="mt-1 text-xs text-amber-900/80 dark:text-amber-200/80">
            The scanner listed them as runtimes or files outside any package manager (for example the Node.js, Python or Java the image runs on),
            and heretix has no source to look them up in. Having no alerts for them does not mean they are safe.
          </p>
          <ul className="mt-2 space-y-0.5 text-xs">
            {notSearchable.map((n) => (
              <li key={n.ecosystem}>
                <span className="font-mono">{n.ecosystem}</span>
                <span className="ml-2 text-muted-foreground">{n.packages === 1 ? "1 package" : `${n.packages.toLocaleString()} packages`}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {leftOutFindings > 0 && (
        <p className="text-sm text-muted-foreground">
          {leftOutFindings === 1 ? "1 finding was" : `${leftOutFindings.toLocaleString()} findings were`} left out of the last scan by the
          Unfixed Findings setting (Settings, Vulnerability API): no fixed version, and the vendor has none coming.
        </p>
      )}

      {/* Alert Summary */}
      {cutPackages.length > 0 && (
        <div className="rounded-lg border border-amber-400 bg-amber-50 p-4 text-sm dark:border-amber-700 dark:bg-amber-950/40">
          <p className="font-medium text-amber-900 dark:text-amber-200">
            {cutPackages.length === 1 ? "1 package has" : `${cutPackages.length} packages have`} more findings than heretix-api sends
          </p>
          <p className="mt-1 text-xs text-amber-900/80 dark:text-amber-200/80">
            Only the most severe findings of each (known exploited first, then by CVSS) became alerts, so the alert counts on this page are at least these numbers.
          </p>
          <ul className="mt-2 space-y-0.5 text-xs">
            {cutPackages.slice(0, 8).map((p) => (
              <li key={`${p.name}@${p.version}`} title={cutExplanation(p)}>
                <span className="font-mono">{p.name} {p.version}</span>
                <span className="ml-2 text-muted-foreground">{cutLabel(p)} findings</span>
              </li>
            ))}
            {cutPackages.length > 8 && <li className="text-muted-foreground">and {cutPackages.length - 8} more (see the Packages tab)</li>}
          </ul>
        </div>
      )}

      <AlertSummaryBlock
        binary={{ summary: alertSummary, kevCount }}
        source={{ summary: sourceSummary.summary, kevCount: sourceSummary.kevCount }}
        assetId={id}
      />

      {/* Remediation / Packages / Dependency Graph tabs. Opens on Remediation:
          what to change comes before the package list. */}
      {/* Keyed by the link's tab and focus: a link from an alert on this same page changes only
          the query, and Tabs and the graph read theirs when they mount. */}
      {/* The selected tab is kept in the address (?tab=), so Back from an alert opened out of a
          tab returns to it; a link's ?focus= is dropped once another tab is chosen. */}
      <UrlTabs
        key={`${initialTab}:${focusParam ?? ""}`}
        defaultValue={initialTab}
        values={LINKABLE_TABS.filter((t) => t !== "services" || hasRuntimeFacts)}
        firstValue="remediation"
        drop={["focus"]}
      >
        <div className="flex items-center justify-between">
          <TabsList>
            <TabsTrigger value="remediation">Remediation</TabsTrigger>
            {hasRuntimeFacts && <TabsTrigger value="services">Services</TabsTrigger>}
            <TabsTrigger value="packages">Packages</TabsTrigger>
            <TabsTrigger value="graph">Dependency Graph</TabsTrigger>
          </TabsList>
          <div className="flex items-center gap-2">
            {asset.packageHistories.length > 0 && (
              <PackageHistoryModal entries={asset.packageHistories} />
            )}
            <WriteGate><AddPackageDialog assetId={id} /></WriteGate>
          </div>
        </div>
        {/* The tab content sits in a card, as on Settings, so it reads apart from the page. */}
        <TabsContent value="remediation">
          <Card><CardContent><RemediationTab assetId={id} isImage={asset.assetType === "docker_image"} /></CardContent></Card>
        </TabsContent>
        {hasRuntimeFacts && (
          <TabsContent value="services">
            <Card><CardContent><ServicesTab assetId={id} /></CardContent></Card>
          </TabsContent>
        )}
        <TabsContent value="packages">
          <Card><CardContent><PackagesView data={packagesWithAlerts} assetId={id} findings={sourceFindings} fixSources={fixSources} /></CardContent></Card>
        </TabsContent>
        <TabsContent value="graph">
          <Card><CardContent><DependencyGraphLoader assetId={id} initialFocus={focusParam} /></CardContent></Card>
        </TabsContent>
      </UrlTabs>
    </div>
    </WriteModeProvider>
    </AlertViewProvider>
  )
}

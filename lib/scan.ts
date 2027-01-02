import { randomUUID } from "node:crypto"
import type { Prisma } from "@prisma/client"
import { prisma } from "@/lib/db"
import { batchSearch, searchAllByCPE, type UnknownBuild, type VulnSearchResult } from "@/lib/heretix-api"
import { isUnsearchableEcosystem, mergeNoData, noDataList } from "@/lib/no-data"
import { changeStatusIfUnchanged } from "@/lib/alerts"
import { writeInSlices } from "@/lib/in-slices"
import { scanQueue } from "@/lib/scan-queue"
import { notifySlackIfNeeded, type AlertSummary } from "@/lib/slack"
import { logger } from "@/lib/logger"
import { calculateDueDate } from "@/lib/sla"
import { loadSlaConfig, syncDueDates, writeCisaFacts } from "@/lib/sla-dates"
import { cisaFactsOf, sameCisaFacts, type CisaFacts } from "@/lib/bod-26-04"
import { diffAlertMetadata } from "@/lib/alert-metadata"
import {
  AUTO_RESOLVE_PREFIX, MISSING_GRACE_MS, RESOLVE_REASONS, dataRereadSince, decideAbsentAlerts, isCompleteBatchResult, relatedSources,
  type AbsenceCause,
} from "@/lib/scan-resolve"
import { sourceLastSuccess } from "@/lib/source-status"
import { isUnfixedExclusionOn, UNFIXED_LEFT_OUT_REASON } from "@/lib/unfixed-findings"
import { findInactiveKernels, INACTIVE_KERNEL_CATEGORY, isInactiveKernelExclusionOn } from "@/lib/inactive-kernel"
import { ROLE_NOT_INSTALLED_JUSTIFICATION, roleNotInstalled, roleNotInstalledNote } from "@/lib/windows-roles"
import { distroAdvisoryOf } from "@/lib/fix-source"
import { parseNewestBase, searchNewestBase } from "@/lib/newest-base"

const BATCH_SIZE = 1000

// A package whose result set may have findings missing from the response cannot
// have its alerts reconciled: an alert absent from a truncated result is not
// evidence it is fixed. The batch endpoint says when it cut a package (see
// isCompleteBatchResult), and searchAllByCPE when it could not read everything.
//
// The most findings a package searched by its CPE gets: what the batch endpoint
// returns for one package.
const CPE_MAX_RESULTS = 20_000

// Findings are keyed on package name + version + externalId. Ecosystem is left out
// because heretix-api may report a different one for the same finding between scans.
const findingKey = (name: string, version: string, externalId: string) =>
  JSON.stringify([name, version, externalId])
const packageKey = (name: string, version: string) => JSON.stringify([name, version])

/**
 * Closes off the scan jobs a stopped process left behind.
 *
 * A scan only lives for as long as the process running it, so a job still marked
 * running when the server starts was interrupted by a restart, a deploy or a crash
 * and will never complete. Without this it sits in the scan history as "running"
 * for good. Like the cron registration, this assumes one server process: a second
 * instance starting up would write off a scan the first one is still running.
 */
export async function failInterruptedScanJobs(): Promise<number> {
  const { count } = await prisma.scanJob.updateMany({
    where: { status: "running" },
    data: {
      status: "failed",
      completedAt: new Date(),
      errorMsg: "Interrupted: the server stopped while the scan was running",
    },
  })
  if (count > 0) logger.warn("marked interrupted scan jobs as failed", { count })
  return count
}

export type ScanResult = { newAlerts: number; resolvedAlerts: number; heldAlerts: number; cutPackages: number }

/**
 * Scans an asset when its turn comes: every scan, whoever starts it, waits in one queue
 * (lib/scan-queue.ts). Imports and people's changes do not wait for it, so what a scan read at
 * its start may have changed when it writes: see changeStatusIfUnchanged and installedNow.
 */
export function scanAsset(assetId: string): Promise<ScanResult> {
  return scanQueue().run(() => scanAssetNow(assetId), assetId)
}

/** Like scanAsset, but asks when its turn comes whether to scan at all; null when not. */
export function runQueuedScan(assetId: string, stillWanted: () => Promise<boolean>): Promise<ScanResult | null> {
  return scanQueue().run(async () => (await stillWanted()) ? scanAssetNow(assetId) : null, assetId)
}

async function scanAssetNow(
  assetId: string
): Promise<ScanResult> {
  const asset = await prisma.asset.findUnique({
    where: { id: assetId },
    include: { packages: true, assetTags: true },
  })
  if (!asset) throw new Error(`Asset not found: ${assetId}`)

  // Load SLA configuration
  const slaConfig = await loadSlaConfig()

  // The scan before this one: a package update since then is what lets an
  // alert that vanished be resolved at once (see lib/scan-resolve.ts).
  const previousScan = await prisma.scanJob.findFirst({
    where: { assetId, status: "completed" },
    orderBy: { completedAt: "desc" },
    select: { completedAt: true, heldAlerts: true },
  })

  const job = await prisma.scanJob.create({
    data: { assetId, status: "running", startedAt: new Date() },
  })

  const startedAt = Date.now()
  const excludeUnfixed = await isUnfixedExclusionOn()

  const pkgs = asset.packages.filter(
    (p) => p.name.trim().length > 0 && p.version.trim().length > 0
  )
  // scope=excluded covers both npm dev-only packages and, as of heretix-cli's
  // kernel/build-toolchain classification, OS packages that ship in the image
  // but never run (kernel headers, compilers, linkers). Neither contributes to
  // the image's actual attack surface, so they are never sent to heretix-api.
  //
  // An installed kernel the host did not boot (the previous one an update left behind)
  // is set aside the same way while the setting is on (lib/inactive-kernel.ts). It is
  // marked on the Package (scope and category) so the pages show why, and unmarked as
  // soon as it is no longer one, or the setting is off.
  const inactiveKernels = (await isInactiveKernelExclusionOn()) ? findInactiveKernels(pkgs) : []
  const inactiveKernelKeys = new Set(inactiveKernels.map((p) => packageKey(p.name, p.version)))
  const wasInactiveKernel = (p: { category: string | null }) => p.category === INACTIVE_KERNEL_CATEGORY
  const isExcluded = (p: (typeof pkgs)[number]) =>
    inactiveKernelKeys.has(packageKey(p.name, p.version)) || (p.scope === "excluded" && !wasInactiveKernel(p))
  const runtimePkgs = pkgs.filter((p) => !isExcluded(p))
  const excludedPkgs = pkgs.filter(isExcluded)
  const cpePkgs = runtimePkgs.filter((p) => p.cpe && p.cpe.trim().length > 0)
  const cpeless = runtimePkgs.filter((p) => !p.cpe || p.cpe.trim().length === 0)
  // A runtime or file a scanner found outside any package manager (ecosystem "generic", "pear",
  // "unknown") has nothing to be looked up by. It is not sent, and the scan says so (below),
  // so that its empty result is not read as "no vulnerabilities".
  const unsearchablePkgs = cpeless.filter((p) => isUnsearchableEcosystem(p.ecosystem))
  const normalPkgs = cpeless.filter((p) => !isUnsearchableEcosystem(p.ecosystem))

  // heretix-api echoes back the package name/version it matched against, not the
  // Package row itself, so sourcePackage (sent with the search for Debian, Ubuntu
  // and Alpine, but never part of alert identity) has to be looked up from the row.
  const sourcePackageByKey = new Map(pkgs.map((p) => [packageKey(p.name, p.version), p.sourcePackage]))
  // The optional features installed on a Windows Server, from its OS package;
  // empty (unknown) for every other package. See lib/windows-roles.ts.
  const windowsFeaturesByKey = new Map(pkgs.map((p) => [packageKey(p.name, p.version), p.windowsFeatures]))

  logger.info("scan started", {
    assetId,
    totalPackages: pkgs.length,
    normalPackages: normalPkgs.length,
    cpePackages: cpePkgs.length,
    excludedPackages: excludedPkgs.length,
  })

  try {
    // Keep the marker of an inactive kernel on its Package row in step with this scan.
    const toMark = inactiveKernels.filter((p) => !(p.scope === "excluded" && wasInactiveKernel(p)))
    const toUnmark = pkgs.filter((p) => wasInactiveKernel(p) && !inactiveKernelKeys.has(packageKey(p.name, p.version)))
    for (const p of toMark) {
      await prisma.package.update({ where: { id: p.id }, data: { scope: "excluded", category: INACTIVE_KERNEL_CATEGORY } })
    }
    for (const p of toUnmark) {
      await prisma.package.update({ where: { id: p.id }, data: { scope: null, category: null } })
    }

    // Every alert on the asset, read once. Serves both as the dedup index and as the
    // set reconciliation works from once the scan results are known.
    const existingAlerts = await prisma.alert.findMany({
      where: { assetId },
      select: {
        id: true,
        packageName: true,
        packageVersion: true,
        ecosystem: true,
        externalId: true,
        status: true,
        resolveReason: true,
        cvssScore: true,
        cvssVector: true,
        severity: true,
        isKev: true,
        epssScore: true,
        epssPercentile: true,
        kevDateAdded: true,
        ssvcAutomatable: true,
        ssvcTechnicalImpact: true,
        fixedVersion: true,
        detectedAt: true,
        kevNoticedAt: true,
        sourcePackage: true,
        distroPriority: true,
        fixStatus: true,
        fixStatusDetail: true,
        component: true,
        sources: true,
        distroAdvisory: true,
        reopenOnFix: true,
        notApplicableByScan: true,
        missingSince: true,
      },
    })
    const alertsByFinding = new Map(
      existingAlerts.map((a) => [findingKey(a.packageName, a.packageVersion, a.externalId), a])
    )

    /** Findings this scan reported. */
    const seen = new Set<string>()
    /** Packages whose result set is known to be complete, so absences are meaningful. */
    const reconcilable = new Set<string>()
    /** Packages heretix-api cut short: only their most severe findings became alerts (lib/findings-cut.ts). */
    const cutFindings = new Map<string, { name: string; version: string; matched: number | null; returned: number }>()

    // Excluded packages are never queried, but they are still a complete (empty)
    // result: nothing runs from them, so any alert an earlier scan raised against
    // one — before it was classified excluded, or before this version of the
    // scan existed — is closed below exactly like a package heretix-api stopped
    // reporting on.
    for (const p of excludedPkgs) {
      reconcilable.add(packageKey(p.name, p.version))
    }

    /**
     * The packages on the asset at this moment. An import or an edit during the scan can replace
     * one: a finding of the version that is gone would become an alert no later scan closes, and
     * its alerts have moved on to the new version, which this scan did not ask about.
     */
    const installedNow = async () => new Set(
      (await prisma.package.findMany({ where: { assetId }, select: { name: true, version: true } }))
        .map((p) => packageKey(p.name, p.version))
    )

    let reopenedCount = 0
    let renamedCount = 0
    let metadataUpdatedCount = 0
    const severityChangedList: AlertSummary[] = []
    const kevAddedList: AlertSummary[] = []
    const fixAvailableList: AlertSummary[] = []
    const reopenedList: AlertSummary[] = []
    const summarize = (a: (typeof existingAlerts)[number], note: string): AlertSummary => ({
      packageName: a.packageName,
      packageVersion: a.packageVersion,
      sourcePackage: a.sourcePackage,
      externalId: a.externalId,
      severity: a.severity,
      cvssScore: a.cvssScore,
      isKev: a.isKev,
      note,
    })
    // A first scan of a new asset can report thousands of brand-new findings;
    // writing each with its own create() + create() pair is the dominant cost
    // of a scan. Collected here and flushed with createMany, in slices (see
    // WRITE_SLICE), once both search loops are done, instead of two round-trips
    // per finding.
    // ids are generated up front (rather than left to the DB default) so the
    // "detected" AlertEvent rows can be built in the same pass.
    // Each new alert travels with its own events, so a slice saves both at once (see below).
    const pendingNew: { alert: Prisma.AlertCreateManyInput; events: Prisma.AlertEventCreateManyInput[]; summary: AlertSummary | null }[] = []

    // A match under the id already reported does not, by itself, mean nothing
    // changed: heretix-api's own data for that id can move between scans (a CVSS
    // score lands, a severity is revised, KEV status flips), and without this an
    // alert's metadata is only ever refreshed by the separate daily refreshMetadata
    // job — which does not reach an alert whose package has left the inventory
    // entirely, but does reach everything a scan does, so the two now overlap by
    // design rather than one silently covering a gap in the other.
    const updateMetadataIfChanged = async (alert: (typeof existingAlerts)[number], v: VulnSearchResult) => {
      const diff = diffAlertMetadata(
        alert,
        {
          cvssScore: v.cvssScore ?? null,
          cvssVector: v.cvssVector ?? null,
          severity: v.severity ?? null,
          summary: v.summary ?? null,
          isKev: v.isKev ?? false,
          epssScore: v.epssScore ?? null,
          epssPercentile: v.epssPercentile ?? null,
          fixedVersion: v.fixedVersion ?? null,
        },
        slaConfig
      )
      if (!diff.changed) return

      await prisma.alert.update({ where: { id: alert.id }, data: diff.data })
      if (diff.events.length > 0) {
        await prisma.alertEvent.createMany({
          data: diff.events.map((e) => ({ alertId: alert.id, type: e.type, data: e.data })),
        })
      }
      if (diff.slack.severityChanged) severityChangedList.push(diff.slack.severityChanged)
      if (diff.slack.kevAdded) kevAddedList.push(diff.slack.kevAdded)
      if (diff.slack.fixAvailable) fixAvailableList.push(diff.slack.fixAvailable)
      Object.assign(alert, diff.data)
      metadataUpdatedCount++
    }

    // Fields only a scan knows: sourcePackage comes from the inventory, and
    // distroPriority / fixStatus from a package-level match that the daily
    // metadata refresh (a CVE-level lookup) never sees. So do the sources that
    // matched and the distro's own advisory among them (lib/fix-source.ts): an
    // AlmaLinux advisory imported after the alert was raised joins them here.
    // Kept current without a timeline event, since none is a change to the
    // finding itself.
    type ScanOnlyFields = Pick<(typeof existingAlerts)[number], "sourcePackage" | "distroPriority" | "fixStatus" | "fixStatusDetail" | "component" | "sources" | "distroAdvisory">
    const sameValue = (a: unknown, b: unknown) =>
      Array.isArray(a) && Array.isArray(b) ? a.length === b.length && a.every((x, i) => x === b[i]) : a === b
    const syncScanOnlyFields = async (alert: (typeof existingAlerts)[number], fields: ScanOnlyFields) => {
      const unchanged = (Object.keys(fields) as (keyof ScanOnlyFields)[]).every((k) => sameValue(alert[k], fields[k]))
      if (unchanged) return
      await prisma.alert.update({ where: { id: alert.id }, data: fields })
      Object.assign(alert, fields)
    }

    // CISA's facts about each CVE, which BOD 26-04 due dates follow. Written together, by
    // value: they are the same few combinations over all alerts, and the first scan after
    // an upgrade fills them in on every one.
    const pendingCisa = new Map<string, { facts: CisaFacts; ids: string[] }>()
    const syncCisaFacts = (alert: (typeof existingAlerts)[number], v: VulnSearchResult) => {
      const facts = cisaFactsOf(v)
      if (!facts || sameCisaFacts(alert, facts)) return
      const key = JSON.stringify(facts)
      const group = pendingCisa.get(key)
      if (group) group.ids.push(alert.id)
      else pendingCisa.set(key, { facts, ids: [alert.id] })
      Object.assign(alert, facts)
    }

    // A finding that is reported again must not stay closed because an earlier scan
    // stopped seeing it. Only the scan's own resolutions are reverted. Written together
    // once the results are in: switching the unfixed findings setting off reopens tens
    // of thousands at once. The event keeps the time of the decision, so a change made
    // to the alert later in this scan reads as coming after it.
    const pendingReopen = new Map<string, { alert: (typeof existingAlerts)[number]; at: Date; summary: AlertSummary | null }>()
    const reopenIfAutoResolved = (alert: (typeof existingAlerts)[number]) => {
      if (alert.status !== "resolved") return
      if (!alert.resolveReason?.startsWith(AUTO_RESOLVE_PREFIX)) return
      // Coming back because the setting was switched off is not news; coming back while
      // it is on means the finding changed (a fix, KEV, the vendor's rating or status).
      const quiet = alert.resolveReason === UNFIXED_LEFT_OUT_REASON && !excludeUnfixed
      pendingReopen.set(alert.id, { alert, at: new Date(), summary: quiet ? null : summarize(alert, "detected again after an auto-resolve") })
      alert.status = "open"
    }

    // An alert accepted because no fix existed (the Remediation view's "no fix
    // available" group) is accepted only until one does. Runs after the metadata
    // update, which is what brings in the new fixedVersion.
    const reopenIfFixAvailable = async (alert: (typeof existingAlerts)[number]) => {
      if (alert.status !== "ignored" || !alert.reopenOnFix || !alert.fixedVersion) return
      const changed = await changeStatusIfUnchanged(
        [alert.id],
        { status: "ignored", reopenOnFix: true },
        { status: "open", ignoreReason: null, vexJustification: null, reopenOnFix: false },
        () => ({ data: { from: "ignored", to: "open", reason: `Fix now available: ${alert.fixedVersion}` } }),
      )
      if (changed.length === 0) return
      alert.status = "open"
      alert.reopenOnFix = false
      reopenedCount++
      reopenedList.push(summarize(alert, `fix now available: ${alert.fixedVersion}`))
    }

    // A finding in a Windows Server role the server does not run is not
    // affected (lib/windows-roles.ts). An open alert is set aside as such; one
    // the scan set aside earlier is reopened once the role is installed, or
    // once the installed features are no longer known. Alerts a person has
    // decided on (in progress, or ignored by hand) are left alone.
    const applyRoleApplicability = async (alert: (typeof existingAlerts)[number], v: VulnSearchResult, notApplicable: boolean) => {
      if (notApplicable && alert.status === "open") {
        const changed = await changeStatusIfUnchanged(
          [alert.id],
          // One this scan reopens is still resolved in the database: those are written together, later.
          { status: pendingReopen.has(alert.id) ? "resolved" : "open" },
          { status: "ignored", ignoreReason: "not_affected", vexJustification: ROLE_NOT_INSTALLED_JUSTIFICATION, notApplicableByScan: true },
          () => ({ data: { from: "open", to: "ignored", ignoreReason: "not_affected", reason: roleNotInstalledNote(v.requiresFeatures ?? []) } }),
        )
        if (changed.length === 0) return
        alert.status = "ignored"
        alert.notApplicableByScan = true
        return
      }
      if (!notApplicable && alert.status === "ignored" && alert.notApplicableByScan) {
        const changed = await changeStatusIfUnchanged(
          [alert.id],
          { status: "ignored", notApplicableByScan: true },
          { status: "open", ignoreReason: null, vexJustification: null, notApplicableByScan: false },
          () => ({ data: { from: "ignored", to: "open", reason: "The role is installed on the server, or its features are no longer known" } }),
        )
        if (changed.length === 0) return
        alert.status = "open"
        alert.notApplicableByScan = false
        reopenedCount++
        reopenedList.push(summarize(alert, "role now installed"))
      }
    }

    /**
     * Finds an alert raised under an id this finding used to be reported by.
     *
     * heretix-api reports a finding under its *preferred* id, which is the CVE
     * once one exists and the vendor or OSV id until then. A finding first seen
     * before its CVE was assigned therefore comes back under a different id later,
     * which would otherwise read as the old one disappearing (auto-resolved by the
     * reconciliation below) and an unrelated new one appearing. Matching on the
     * ids it is also known by keeps it a single alert.
     */
    const findByAlias = (packageName: string, packageVersion: string, v: VulnSearchResult) => {
      const reported = v.externalId || v.id
      for (const alias of v.aliases ?? []) {
        if (alias === reported) continue
        const prior = alertsByFinding.get(findingKey(packageName, packageVersion, alias))
        if (prior) return { prior, alias }
      }
      return null
    }

    // Records one finding for a package, whether it came from the package search or
    // from the CPE search: both produce the same alert and the same SLA due date.
    const record = async (
      packageName: string,
      packageVersion: string,
      ecosystem: string,
      fallbackSource: string,
      v: VulnSearchResult,
      sourcePackage: string | null
    ) => {
      const externalId = v.externalId || v.id
      const key = findingKey(packageName, packageVersion, externalId)
      const scanOnly: ScanOnlyFields = {
        sourcePackage,
        distroPriority: v.distroPriority ?? null,
        component: v.component ?? null,
        fixStatus: v.fixStatus ?? null,
        fixStatusDetail: v.fixStatusDetail ?? null,
        sources: v.sources?.length ? v.sources : [v.source || fallbackSource],
        distroAdvisory: distroAdvisoryOf(ecosystem, v.aliases),
      }
      seen.add(key)
      const notApplicable = roleNotInstalled(v.requiresFeatures, windowsFeaturesByKey.get(packageKey(packageName, packageVersion)) ?? [])

      const existing = alertsByFinding.get(key)
      if (existing) {
        await updateMetadataIfChanged(existing, v)
        reopenIfAutoResolved(existing)
        await reopenIfFixAvailable(existing)
        await syncScanOnlyFields(existing, scanOnly)
        syncCisaFacts(existing, v)
        await applyRoleApplicability(existing, v, notApplicable)
        return
      }

      // Not on record under the id just reported, but possibly on record under one
      // this finding was reported by before a CVE was assigned to it.
      const renamed = findByAlias(packageName, packageVersion, v)
      if (renamed) {
        const { prior, alias } = renamed
        await prisma.alert.update({ where: { id: prior.id }, data: { externalId, ...scanOnly } })
        Object.assign(prior, scanOnly)
        await prisma.alertEvent.create({
          data: {
            alertId: prior.id,
            type: "identifier_changed",
            data: { from: alias, to: externalId },
          },
        })
        prior.externalId = externalId
        // The metadata this alert was raised with came from the identity it no
        // longer has — typically a vendor advisory with no CVSS score at all, which
        // is the whole reason its severity read as n/a. diffAlertMetadata compares
        // that stale metadata against the scan result in hand exactly as it would
        // for any other match, so the change surfaces as a normal severity_changed
        // event (and Slack ping) rather than a silent overwrite.
        await updateMetadataIfChanged(prior, v)
        syncCisaFacts(prior, v)
        // Move it in both indexes so the reconciliation below sees it under the id
        // the scan reported, rather than closing it as no longer detected.
        alertsByFinding.delete(findingKey(packageName, packageVersion, alias))
        alertsByFinding.set(key, prior)
        reopenIfAutoResolved(prior)
        await reopenIfFixAvailable(prior)
        await applyRoleApplicability(prior, v, notApplicable)
        renamedCount++
        return
      }

      const detectedAt = new Date()
      const dueDate = calculateDueDate(
        v.severity ?? null,
        v.cvssScore ?? null,
        v.isKev ?? false,
        detectedAt,
        slaConfig
      )

      const id = randomUUID()
      const cvssScore = v.cvssScore ?? null
      const cvssVector = v.cvssVector ?? null
      const severity = v.severity ?? null
      const isKev = v.isKev ?? false
      const epssScore = v.epssScore ?? null
      const epssPercentile = v.epssPercentile ?? null
      const fixedVersion = v.fixedVersion ?? null
      const cisaFacts = cisaFactsOf(v) ?? { kevDateAdded: null, ssvcAutomatable: null, ssvcTechnicalImpact: null }

      const newAlert: Prisma.AlertCreateManyInput = {
        id,
        assetId,
        packageName,
        packageVersion,
        ecosystem,
        externalId,
        ...scanOnly,
        cvssScore,
        cvssVector,
        severity,
        summary: v.summary ?? null,
        isKev,
        epssScore,
        epssPercentile,
        ...cisaFacts,
        fixedVersion,
        approximateMatch: v.approximateMatch ?? false,
        detectedAt,
        dueDate,
        // Raised already set aside when it is in a role the server does not run.
        ...(notApplicable && {
          status: "ignored",
          ignoreReason: "not_affected",
          vexJustification: ROLE_NOT_INSTALLED_JUSTIFICATION,
          notApplicableByScan: true,
        }),
      }
      const newEvents: Prisma.AlertEventCreateManyInput[] = [{
        alertId: id,
        type: "detected",
        data: { cvssScore, severity },
      }]
      if (notApplicable) {
        newEvents.push({
          alertId: id,
          type: "status_changed",
          data: { from: "open", to: "ignored", ignoreReason: "not_affected", reason: roleNotInstalledNote(v.requiresFeatures ?? []) },
        })
      }
      pendingNew.push({
        alert: newAlert,
        events: newEvents,
        // Not announced when set aside: the server is not affected.
        summary: notApplicable ? null : { packageName, packageVersion, sourcePackage, externalId, severity, cvssScore, isKev },
      })
      // Mirrors the shape of existingAlerts' select — this entry can be found
      // again later in the same scan via findByAlias, so it needs to look
      // like a real one to updateMetadataIfChanged/reopenIfAutoResolved.
      alertsByFinding.set(key, {
        id,
        packageName,
        packageVersion,
        ecosystem,
        externalId,
        status: notApplicable ? "ignored" : "open",
        resolveReason: null,
        cvssScore,
        cvssVector,
        severity,
        isKev,
        kevNoticedAt: null,
        epssScore,
        epssPercentile,
        ...cisaFacts,
        fixedVersion,
        detectedAt,
        reopenOnFix: false,
        notApplicableByScan: notApplicable,
        missingSince: null,
        ...scanOnly,
      })
    }

    const chunks: typeof normalPkgs[] = []
    for (let i = 0; i < normalPkgs.length; i += BATCH_SIZE) {
      chunks.push(normalPkgs.slice(i, i + BATCH_SIZE))
    }

    // Ecosystems heretix-api has no data for: an empty answer there is not evidence of anything.
    const noData = new Map<string, number>()
    const noDataEcosystems = new Set<string>()
    // Builds heretix-api cannot judge (an Exchange cumulative update with no fix on record).
    const unknownBuilds = new Map<string, UnknownBuild>()
    for (const p of unsearchablePkgs) noData.set(p.ecosystem, (noData.get(p.ecosystem) ?? 0) + 1)

    /** The ids heretix-api left out of each package's findings (unfixed findings setting). */
    const leftOut = new Map<string, Set<string>>()
    let excludedFindings = 0

    for (const chunk of chunks) {
      const results = await batchSearch(
        chunk.map((p) => ({
          package: p.name,
          version: p.version,
          ...(p.ecosystem.trim().length > 0 && { ecosystem: p.ecosystem }),
          ...(p.sourcePackage && { sourcePackage: p.sourcePackage }),
          ...(p.sourceVersion && { sourceVersion: p.sourceVersion }),
        })),
        (batchNoData, batchUnknown = []) => {
          mergeNoData(noData, batchNoData)
          for (const n of batchNoData) noDataEcosystems.add(n.ecosystem)
          for (const u of batchUnknown) unknownBuilds.set(packageKey(u.package, u.version), u)
        },
        { excludeUnfixed },
      )

      for (const r of results) {
        excludedFindings += r.excluded ?? 0
        if (r.excludedIds?.length) leftOut.set(packageKey(r.package, r.version), new Set(r.excludedIds))
        // Its alerts stay as they are, as for a cut package: nothing loaded cannot show they are fixed.
        if ((r.ecosystem && noDataEcosystems.has(r.ecosystem)) || unknownBuilds.has(packageKey(r.package, r.version))) {
          // not reconcilable
        } else if (isCompleteBatchResult(r)) {
          reconcilable.add(packageKey(r.package, r.version))
        } else {
          cutFindings.set(packageKey(r.package, r.version), {
            name: r.package,
            version: r.version,
            matched: typeof r.total === "number" ? r.total : null,
            returned: r.vulnerabilities.length,
          })
        }
        for (const v of r.vulnerabilities) {
          await record(r.package, r.version, r.ecosystem ?? "", "osv", v, sourcePackageByKey.get(packageKey(r.package, r.version)) ?? null)
        }
      }
    }

    for (const p of cpePkgs) {
      // A scan runs in the background, so it waits out a 429 instead of failing the asset.
      const result = await searchAllByCPE(p.cpe!, { waitOnRateLimit: true, maxResults: CPE_MAX_RESULTS })
      if (result.complete) {
        reconcilable.add(packageKey(p.name, p.version))
      } else if (result.truncated) {
        cutFindings.set(packageKey(p.name, p.version), {
          name: p.name,
          version: p.version,
          matched: result.total,
          returned: result.results.length,
        })
      }
      for (const v of result.results) {
        await record(p.name, p.version, "", "nvd", v, p.sourcePackage)
      }
    }

    const installed = await installedNow()
    const newAlerts = pendingNew.filter((p) => installed.has(packageKey(p.alert.packageName, p.alert.packageVersion)))
    if (newAlerts.length < pendingNew.length) {
      logger.info("findings of packages replaced during the scan left out", { assetId, findings: pendingNew.length - newAlerts.length })
    }
    const newAlertCount = newAlerts.length
    const newAlertsList = newAlerts.flatMap((p) => p.summary ?? [])

    // A slice of alerts and their events in one transaction: a scan that stops part way
    // leaves no alert without its "detected" event, and the next scan creates the rest.
    // The callback form, not the array form: with the array form, ten hosts (three RHEL)
    // in a row ran the app out of its 2 GB heap again; with this one they peak at 1.5 GB.
    if (newAlerts.length > 0) {
      await writeInSlices(newAlerts, (slice) => prisma.$transaction(async (tx) => {
        await tx.alert.createMany({ data: slice.map((p) => p.alert) })
        await tx.alertEvent.createMany({ data: slice.flatMap((p) => p.events) })
      }))
    }

    await writeInSlices([...pendingReopen.values()], async (slice) => {
      const event = (id: string) => ({
        data: { from: "resolved", to: "open", reason: "Detected again by scan" },
        createdAt: pendingReopen.get(id)!.at,
      })
      const cleared = { resolvedAt: null, resolveReason: null }
      const autoResolved = { resolveReason: { startsWith: AUTO_RESOLVE_PREFIX } }
      const idsWhere = (open: boolean) => slice.filter((r) => (r.alert.status === "open") === open).map((r) => r.alert.id)
      const reopened = [
        ...await changeStatusIfUnchanged(idsWhere(true), { status: "resolved", ...autoResolved }, { status: "open", ...cleared }, event),
        // One a later step of this scan set aside keeps that status.
        ...await changeStatusIfUnchanged(idsWhere(false), { status: "ignored", ...autoResolved }, cleared, event),
      ]
      reopenedCount += reopened.length
      reopenedList.push(...reopened.flatMap((id) => pendingReopen.get(id)!.summary ?? []))
    })

    for (const { facts, ids } of pendingCisa.values()) await writeCisaFacts(ids, facts)
    // Once the new, changed and reopened alerts are all saved.
    await syncDueDates({ assetIds: [assetId] })

    // Alerts reported again are no longer missing.
    const reappeared = existingAlerts.filter((a) =>
      a.missingSince && seen.has(findingKey(a.packageName, a.packageVersion, a.externalId))
    )
    if (reappeared.length > 0) {
      await prisma.alert.updateMany({
        where: { id: { in: reappeared.map((a) => a.id) } },
        data: { missingSince: null },
      })
    }

    // Deal with the alerts the scan no longer reports. Only packages that were actually
    // queried and came back with a complete result set take part: a package that left
    // the inventory, was skipped, or hit the result cap says nothing about whether its
    // findings still apply, and a partial answer must never close a real finding.
    // Why one vanished decides what happens to it (lib/scan-resolve.ts). A finding
    // heretix-api names as left out is known to be left out even for a cut package.
    const openAlerts = existingAlerts.filter((a) => a.status === "open" || a.status === "in_progress")
    const isLeftOut = (a: (typeof existingAlerts)[number]) =>
      leftOut.get(packageKey(a.packageName, a.packageVersion))?.has(a.externalId) ?? false
    const stillInstalled = await installedNow()
    const unreported = openAlerts.filter((a) =>
      stillInstalled.has(packageKey(a.packageName, a.packageVersion)) &&
      !seen.has(findingKey(a.packageName, a.packageVersion, a.externalId)) &&
      (isLeftOut(a) || reconcilable.has(packageKey(a.packageName, a.packageVersion)))
    )
    // Someone is working on an in-progress alert: left out or not, it stays theirs to close.
    const absent = unreported.filter((a) => !(a.status === "in_progress" && isLeftOut(a)))
    const stillWorkedOn = unreported.filter((a) => a.status === "in_progress" && isLeftOut(a) && a.missingSince)
    if (stillWorkedOn.length > 0) {
      await prisma.alert.updateMany({ where: { id: { in: stillWorkedOn.map((a) => a.id) } }, data: { missingSince: null } })
    }
    const excludedKeys = new Set(excludedPkgs.map((p) => packageKey(p.name, p.version)))
    const updatedIds = absent.length === 0 ? new Set<string>() : new Set(
      (await prisma.alertEvent.findMany({
        where: {
          alertId: { in: absent.map((a) => a.id) },
          type: "package_changed",
          createdAt: { gt: previousScan?.completedAt ?? new Date(0) },
        },
        select: { alertId: true },
      })).map((e) => e.alertId)
    )
    const now = new Date()
    const causeOf = (a: (typeof absent)[number]): AbsenceCause =>
      isLeftOut(a) ? "unfixed_left_out"
        : inactiveKernelKeys.has(packageKey(a.packageName, a.packageVersion)) ? "kernel_inactive"
        : excludedKeys.has(packageKey(a.packageName, a.packageVersion)) ? "package_excluded"
        : updatedIds.has(a.id) ? "package_updated"
        : "not_reported"
    // An alert past its grace period is resolved only once its data has been read again since it
    // went missing (lib/scan-resolve.ts). heretix-api is asked only when one is.
    const pastGrace = absent.some((a) =>
      a.missingSince && now.getTime() - a.missingSince.getTime() >= MISSING_GRACE_MS && causeOf(a) === "not_reported")
    const lastSuccess = pastGrace ? await sourceLastSuccess() : null
    const knownSources = new Set(lastSuccess?.keys() ?? [])
    const decision = decideAbsentAlerts(
      absent.map((a) => ({
        id: a.id,
        missingSince: a.missingSince,
        cause: causeOf(a),
        dataReread: lastSuccess && a.missingSince
          ? dataRereadSince(relatedSources(a, knownSources), lastSuccess, a.missingSince)
          : undefined,
      })),
      openAlerts.length,
      now
    )

    const byId = new Map(existingAlerts.map((a) => [a.id, a]))
    let resolvedCount = 0
    for (const cause of Object.keys(RESOLVE_REASONS) as AbsenceCause[]) {
      for (const from of ["open", "in_progress"]) {
        const ids = decision.resolve.filter((r) => r.cause === cause && byId.get(r.id)!.status === from).map((r) => r.id)
        await writeInSlices(ids, async (slice) => {
          const resolved = await changeStatusIfUnchanged(
            slice,
            { status: from },
            { status: "resolved", resolvedAt: now, resolveReason: RESOLVE_REASONS[cause], missingSince: null },
            () => ({ data: { from, to: "resolved", reason: RESOLVE_REASONS[cause] } }),
          )
          resolvedCount += resolved.length
        })
      }
    }
    if (decision.startMissing.length > 0) {
      await prisma.alert.updateMany({
        where: { id: { in: decision.startMissing } },
        data: { missingSince: now },
      })
    }
    const heldCount = decision.held.length
    const heldAlertsList: AlertSummary[] = decision.held.map((id) => {
      const a = byId.get(id)!
      return { packageName: a.packageName, packageVersion: a.packageVersion, sourcePackage: a.sourcePackage, externalId: a.externalId, severity: a.severity, cvssScore: a.cvssScore, isKev: a.isKev }
    })

    // Keep which packages were cut, so the pages can say so: the alerts are only
    // the most severe findings of those. A package that is no longer cut is cleared.
    if (cutFindings.size > 0 || pkgs.some((p) => p.findingsCut)) {
      await prisma.package.updateMany({
        where: { assetId, findingsCut: true },
        data: { findingsCut: false, findingsMatched: null, findingsReturned: null },
      })
      for (const c of cutFindings.values()) {
        await prisma.package.updateMany({
          where: { assetId, name: c.name, version: c.version },
          data: { findingsCut: true, findingsMatched: c.matched, findingsReturned: c.returned },
        })
      }
    }

    // What the newest build of an image's base still has, for the Remediation tab. Apart from the
    // alerts: when it cannot be asked the scan stands, and the tab says it is not compared.
    const newestBase = parseNewestBase(asset.newestBase)
    if (newestBase) {
      const left = await searchNewestBase(newestBase).catch((err) => {
        logger.warn("newest base image not compared", { assetId, error: err instanceof Error ? err.message : String(err) })
        return null
      })
      // Not over what an import during this scan brought: that one is for its own scan.
      await prisma.asset.updateMany({
        where: { id: assetId, inventoryAt: asset.inventoryAt },
        data: { newestBase: { ...newestBase, left } },
      })
    }

    await prisma.scanJob.update({
      where: { id: job.id },
      data: {
        status: "completed", completedAt: new Date(), newAlerts: newAlertCount, heldAlerts: heldCount, cutPackages: cutFindings.size, excludedFindings,
        noDataEcosystems: noDataList(noData) ?? undefined,
        unknownBuilds: unknownBuilds.size > 0 ? [...unknownBuilds.values()] : undefined,
      },
    })
    await prisma.asset.update({
      where: { id: assetId },
      data: { scannedAt: new Date() },
    })

    logger.info("scan completed", {
      assetId,
      newAlerts: newAlertCount,
      resolvedAlerts: resolvedCount,
      heldAlerts: heldCount,
      waitingForSourceAlerts: decision.waiting.length,
      leftOutFindings: excludedFindings,
      reopenedAlerts: reopenedCount,
      renamedAlerts: renamedCount,
      metadataUpdatedAlerts: metadataUpdatedCount,
      reconciledPackages: reconcilable.size,
      scannedPackages: pkgs.length,
      durationMs: Date.now() - startedAt,
    })

    const assetTagIds = asset.assetTags.map((at) => at.tagId)
    if (newAlertsList.length > 0) {
      await notifySlackIfNeeded({
        assetName: asset.name || asset.hostname,
        assetTagIds,
        triggerType: "detected",
        alerts: newAlertsList,
      })
    }
    if (severityChangedList.length > 0) {
      await notifySlackIfNeeded({
        assetName: asset.name || asset.hostname,
        assetTagIds,
        triggerType: "severity_changed",
        alerts: severityChangedList,
      })
    }
    if (kevAddedList.length > 0) {
      await notifySlackIfNeeded({
        assetName: asset.name || asset.hostname,
        assetTagIds,
        triggerType: "kev_added",
        alerts: kevAddedList,
      })
    }

    if (fixAvailableList.length > 0) {
      await notifySlackIfNeeded({
        assetName: asset.name || asset.hostname,
        assetTagIds,
        triggerType: "fix_available",
        alerts: fixAvailableList,
      })
    }

    if (reopenedList.length > 0) {
      await notifySlackIfNeeded({
        assetName: asset.name || asset.hostname,
        assetTagIds,
        triggerType: "reopened",
        alerts: reopenedList,
      })
    }

    if (heldAlertsList.length > 0 && !previousScan?.heldAlerts) {
      await notifySlackIfNeeded({
        assetName: asset.name || asset.hostname,
        assetTagIds,
        triggerType: "scan_held",
        alerts: heldAlertsList,
      })
    }

    return { newAlerts: newAlertCount, resolvedAlerts: resolvedCount, heldAlerts: heldCount, cutPackages: cutFindings.size }
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Unknown error"
    await prisma.scanJob.update({
      where: { id: job.id },
      data: { status: "failed", completedAt: new Date(), errorMsg: msg },
    })
    logger.warn("scan failed", { assetId, error: msg })
    throw err
  }
}

export type ScanAllResult = { total: number; failures: { assetId: string; assetName: string; error: string }[] }

export type ScanAllProgress = { done: number; total: number; failed: number }

/**
 * Scan every asset, one after another. `onProgress` hears how far it got: once
 * the assets are counted, then after each one. Run it through runScanAll
 * (lib/scan-all-run.ts), which keeps two runs from overlapping.
 */
export async function scanAllAssets(onProgress?: (p: ScanAllProgress) => void): Promise<ScanAllResult> {
  const assets = await prisma.asset.findMany({ select: { id: true, name: true, hostname: true } })
  const failures: ScanAllResult["failures"] = []
  const total = assets.length
  const startedAt = Date.now()

  logger.info("scan all assets started", { total })
  onProgress?.({ done: 0, total, failed: 0 })

  for (let i = 0; i < assets.length; i++) {
    const asset = assets[i]
    try {
      await scanAsset(asset.id)
      logger.info("scan all assets progress", { assetId: asset.id, index: i + 1, total })
    } catch (err) {
      // Continue scanning remaining assets even if one fails; the caller reports them together.
      failures.push({ assetId: asset.id, assetName: asset.name || asset.hostname, error: err instanceof Error ? err.message : String(err) })
    }
    onProgress?.({ done: i + 1, total, failed: failures.length })
  }

  logger.info("scan all assets completed", { total, failed: failures.length, durationMs: Date.now() - startedAt })
  return { total, failures }
}

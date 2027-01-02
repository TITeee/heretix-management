import { NextRequest, NextResponse } from "next/server"
import { Prisma } from "@prisma/client"
import { areAutoScansPaused } from "@/lib/scan-pause"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { createAuditLog } from "@/lib/audit"
import { diffPackages } from "@/lib/package-diff"
import { carryAlertsAcrossOsUpgrade, carryForwardAlerts } from "@/lib/alerts"
import { PURL_TYPE_MAP } from "@/lib/purl"
import { convertCycloneDXToInventory } from "@/lib/cyclonedx"
import type { InstalledProgramInput } from "@/lib/installed-programs"
import { withApiErrorHandling } from "@/lib/api-handler"
import { authenticate } from "@/lib/api-auth"
import { auditIdentity, type ApiTokenScope } from "@/lib/api-token"
import { scanAsset } from "@/lib/scan"
import { queueScanAfterImport, SCAN_PAUSED, scanAuditDetail } from "@/lib/scan-after-import"
import { importBodyMaxBytes, readJsonBody } from "@/lib/request-body"
import { demoModeBlocked } from "@/lib/demo-mode"
import { escapeLike } from "@/lib/like"

export const GET = withApiErrorHandling("assets.list", async (req: NextRequest) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const { searchParams } = new URL(req.url)
  const search = searchParams.get("search")?.trim()
  const limit = parseInt(searchParams.get("limit") ?? "0")

  const assets = await prisma.asset.findMany({
    where: search ? {
      OR: [
        { name: { contains: escapeLike(search), mode: "insensitive" } },
        { hostname: { contains: escapeLike(search), mode: "insensitive" } },
      ],
    } : undefined,
    orderBy: { createdAt: "desc" },
    ...(limit > 0 && { take: limit }),
    include: { _count: { select: { packages: true, alerts: true } } },
    omit: { newestBase: true },
  })
  return NextResponse.json(assets)
})

export const POST = withApiErrorHandling("assets.create", async (req: NextRequest) => {
  const blocked = demoModeBlocked()
  if (blocked) return blocked
  // Every import is followed by a scan in the background. ?scan=true waits for it
  // instead, so a CI job gets its findings in the answer.
  const scanAfterImport = req.nextUrl.searchParams.get("scan") === "true"
  const requiredScopes: ApiTokenScope[] = scanAfterImport ? ["import", "scan"] : ["import"]
  const authResult = await authenticate(req, requiredScopes)
  if ("response" in authResult) return authResult.response
  const { actor } = authResult
  const audit = auditIdentity(actor)

  const body = await readJsonBody(req, importBodyMaxBytes())

  // Convert the CycloneDX BOM to the shape the import below reads. It comes as the
  // whole body (CI) or as body.inventory (the console's file upload). Anything else
  // sent as an inventory is heretix-cli's old inventory.json, which ended in 0.4.0.
  if (body.bomFormat === "CycloneDX") {
    body.inventory = convertCycloneDXToInventory(body)
  } else if (body.inventory?.bomFormat === "CycloneDX") {
    body.inventory = convertCycloneDXToInventory(body.inventory)
  } else if (body.inventory) {
    return NextResponse.json(
      { error: "Only CycloneDX SBOMs can be imported. The inventory.json format of older heretix-cli versions is no longer supported; collect a CycloneDX SBOM with a current heretix-cli." },
      { status: 400 }
    )
  }

  const { name, inventory, hostname: simpleHostname, assetType: simpleAssetType, dryRun } = body

  // Simple creation (no inventory) — used by Add Manually
  if (!inventory) {
    // An import token imports inventories; creating an empty asset by hand is
    // a console action, outside what the "import" scope grants.
    if (actor.via === "token") {
      return NextResponse.json({ error: "An inventory or CycloneDX SBOM is required" }, { status: 400 })
    }
    if (!simpleHostname) {
      return NextResponse.json({ error: "hostname is required" }, { status: 400 })
    }
    const existing = await prisma.asset.findFirst({ where: { hostname: simpleHostname } })
    if (existing) {
      return NextResponse.json({ error: "Hostname already exists" }, { status: 409 })
    }
    const asset = await prisma.asset.create({
      data: {
        name: name ?? simpleHostname,
        hostname: simpleHostname,
        assetType: simpleAssetType === "docker_image" ? "docker_image" : "host",
        osId: "manual",
        osVersionId: "manual",
        osName: "Manual Asset",
      },
    })
    await createAuditLog({
      ...audit,
      action: "asset_created", target: asset.name || asset.hostname,
      detail: `hostname: ${asset.hostname}`,
    })
    return NextResponse.json(asset, { status: 201 })
  }

  if (!inventory?.packages || !Array.isArray(inventory.packages)) {
    return NextResponse.json({ error: "Invalid inventory format" }, { status: 400 })
  }

  // With an inventory, `hostname` overrides the one in the file. Assets are
  // matched by hostname, and a scanner decides what that is: Trivy names an
  // image with its tag ("myapp:1.0"), so without an override every tag becomes
  // a separate asset, with no way to track one image across versions. It can
  // also come as ?hostname=, for a raw SBOM posted as the whole body (CI).
  const hostnameOverride =
    (typeof simpleHostname === "string" ? simpleHostname.trim() : "") ||
    (req.nextUrl.searchParams.get("hostname")?.trim() ?? "")

  // Guards blank as well as missing: "" is truthy-adjacent enough (a string) that
  // `?? "unknown"` alone would let it through, and hostname is now @unique — two
  // imports that both resolve to "" would collide on that constraint instead of
  // on the deliberate "unknown" placeholder every caller already expects.
  const hostname = hostnameOverride ||
    (typeof inventory.hostname === "string" && inventory.hostname.trim()) || "unknown"
  const assetType = inventory.type === "docker_image" ? "docker_image" : "host"
  const incomingPackages = inventory.packages.map((p: {
    name: string
    version: string
    rawVersion: string
    ecosystem: string
    source: string
    location?: string
    direct?: boolean | null
    deps?: string[]
    scope?: string | null
    category?: string | null
    sourcePackage?: string | null
    sourceVersion?: string | null
    licenses?: unknown
    windowsFeatures?: unknown
    inUse?: boolean | null
    usedBy?: unknown
    needsRestart?: boolean
    restartNeededBy?: unknown
  }) => ({
    name: p.name,
    version: p.version,
    rawVersion: p.rawVersion,
    ecosystem: PURL_TYPE_MAP[p.ecosystem] ?? p.ecosystem,
    source: p.source,
    location: p.location ?? null,
    direct: p.direct ?? null,
    deps: p.deps ?? [],
    scope: p.scope ?? null,
    category: p.category ?? null,
    sourcePackage: p.sourcePackage ?? null,
    sourceVersion: p.sourceVersion ?? null,
    licenses: Array.isArray(p.licenses)
      ? p.licenses.filter((l): l is string => typeof l === "string" && l.trim() !== "")
      : [],
    windowsFeatures: Array.isArray(p.windowsFeatures)
      ? p.windowsFeatures.filter((f): f is string => typeof f === "string" && f.trim() !== "")
      : [],
    inUse: typeof p.inUse === "boolean" ? p.inUse : null,
    usedBy: Array.isArray(p.usedBy)
      ? p.usedBy.filter((u): u is string => typeof u === "string" && u.trim() !== "")
      : [],
    needsRestart: p.needsRestart === true,
    restartNeededBy: Array.isArray(p.restartNeededBy)
      ? p.restartNeededBy.filter((u): u is string => typeof u === "string" && u.trim() !== "")
      : [],
  }))

  const installedPrograms: InstalledProgramInput[] = inventory.installedPrograms ?? []

  const existing = await prisma.asset.findFirst({ where: { hostname } })

  // Preview mode for the manual upload UI: report what an import would do
  // (which existing asset it matches, and the package diff) without
  // committing, so the user can confirm before a hostname collision
  // silently overwrites the wrong asset.
  if (dryRun) {
    if (!existing) return NextResponse.json({ hostname, existing: null })

    const existingPkgs = await prisma.package.findMany({
      where: { assetId: existing.id, source: { not: "manual" } },
      select: { name: true, ecosystem: true, version: true },
    })
    const { toCreate, toDelete, supersededVersions } = diffPackages(
      existingPkgs,
      incomingPackages as { name: string; version: string; ecosystem: string }[]
    )

    return NextResponse.json({
      hostname,
      existing: { id: existing.id, name: existing.name, hostname: existing.hostname, scannedAt: existing.scannedAt },
      diff: {
        added: toCreate.length,
        removed: toDelete.length,
        // Upgrades are a subset of the removals, surfaced separately because those
        // are the ones whose open alerts follow the package to its new version.
        superseded: supersededVersions.filter((s) => s.successor).length,
      },
    })
  }

  if (existing) {
    const existingPkgs = await prisma.package.findMany({
      where: { assetId: existing.id, source: { not: "manual" } },
    })

    type IncomingPkg = { name: string; version: string; rawVersion: string; ecosystem: string; source: string; location: string | null; direct: boolean | null; deps: string[]; scope: string | null; category: string | null; sourcePackage: string | null; sourceVersion: string | null; licenses: string[]; windowsFeatures: string[]; inUse: boolean | null; usedBy: string[]; needsRestart: boolean; restartNeededBy: string[] }
    const { toCreate, toUpdateMeta, toDelete, supersededVersions } = diffPackages(
      existingPkgs,
      incomingPackages as IncomingPkg[]
    )

    const historyEntries: {
      packageName: string
      ecosystem: string
      action: string
      oldVersion?: string
      newVersion?: string
    }[] = [
      ...toCreate.map(p => ({ packageName: p.name, ecosystem: p.ecosystem, action: "added", newVersion: p.version })),
      ...toDelete.map(p => ({ packageName: p.name, ecosystem: p.ecosystem, action: "removed", oldVersion: p.version })),
    ]

    // Matched rows keep their identity; only the mutable metadata can differ
    // (e.g. re-import after a collector fix filled in deps).
    const metaChanged = toUpdateMeta.filter(({ existing: ex, incoming: inc }) =>
      ex.direct !== inc.direct ||
      ex.location !== inc.location ||
      ex.rawVersion !== inc.rawVersion ||
      ex.scope !== inc.scope ||
      ex.category !== inc.category ||
      ex.sourcePackage !== inc.sourcePackage ||
      ex.sourceVersion !== inc.sourceVersion ||
      JSON.stringify(ex.licenses) !== JSON.stringify(inc.licenses) ||
      JSON.stringify(ex.windowsFeatures) !== JSON.stringify(inc.windowsFeatures) ||
      ex.inUse !== inc.inUse ||
      ex.needsRestart !== inc.needsRestart ||
      JSON.stringify(ex.usedBy) !== JSON.stringify(inc.usedBy) ||
      JSON.stringify(ex.restartNeededBy) !== JSON.stringify(inc.restartNeededBy) ||
      JSON.stringify(ex.deps) !== JSON.stringify(inc.deps ?? [])
    )

    // Execute all package changes + history in one transaction.
    // A full re-import of a large asset touches every package row (hundreds of
    // individual create/update/delete statements, since Prisma has no bulk
    // upsert), which can run past the default 5s transaction timeout — that
    // showed up as an opaque "Failed to create asset" on a big asset's re-import.
    await prisma.$transaction([
      // Not part of the package diff: the list is what the last SBOM says, replaced as a whole.
      prisma.installedProgram.deleteMany({ where: { assetId: existing.id } }),
      prisma.installedProgram.createMany({ data: installedPrograms.map((p) => ({ assetId: existing.id, ...p })) }),
      prisma.package.deleteMany({ where: { id: { in: toDelete.map(p => p.id) } } }),
      ...toCreate.map((p: IncomingPkg) =>
        prisma.package.create({ data: { assetId: existing.id, ...p, deps: p.deps ?? [] } })
      ),
      ...metaChanged.map(({ existing: ex, incoming: inc }) =>
        prisma.package.update({
          where: { id: ex.id },
          data: { rawVersion: inc.rawVersion, location: inc.location, direct: inc.direct, deps: inc.deps ?? [], scope: inc.scope, category: inc.category, sourcePackage: inc.sourcePackage, sourceVersion: inc.sourceVersion, licenses: inc.licenses, windowsFeatures: inc.windowsFeatures, inUse: inc.inUse, usedBy: inc.usedBy, needsRestart: inc.needsRestart, restartNeededBy: inc.restartNeededBy },
        })
      ),
      ...(historyEntries.length > 0
        ? [prisma.packageHistory.createMany({
            data: historyEntries.map(h => ({ assetId: existing.id, ...h })),
          })]
        : []),
    ], { timeout: 60_000, maxWait: 15_000 })

    // Carry the alerts of an upgraded package over to the version that replaced it,
    // so a finding that survives the upgrade stays the same alert instead of being
    // closed here and raised again as a new one. Whether it survives is not decided
    // here: the next scan asks heretix-api and closes the ones it no longer reports.
    for (const superseded of supersededVersions) {
      if (!superseded.successor) continue
      await carryForwardAlerts(
        {
          assetId: existing.id,
          name: superseded.name,
          version: superseded.version,
          ecosystem: superseded.ecosystem,
        },
        {
          assetId: existing.id,
          name: superseded.name,
          version: superseded.successor,
          ecosystem: superseded.ecosystem,
        }
      )
    }

    await carryAlertsAcrossOsUpgrade(existing.id, existingPkgs, incomingPackages as IncomingPkg[])

    const asset = await prisma.asset.update({
      where: { id: existing.id },
      omit: { newestBase: true },
      data: {
        // Only a given name renames the asset: a CI upload without one must
        // keep the display name someone set in the console.
        ...(typeof name === "string" && name.trim() !== "" && { name: name.trim() }),
        assetType,
        osId: inventory.os?.id ?? "unknown",
        osVersionId: inventory.os?.versionId ?? "unknown",
        osName: inventory.os?.name ?? "Unknown",
        scannedAt: inventory.scannedAt ? new Date(inventory.scannedAt) : null,
        inventoryAt: inventory.collectedAt ? new Date(inventory.collectedAt) : null,
        scheduledSeenAt: inventory.schedule ? new Date() : null,
        scheduledApply: inventory.schedule?.apply ?? null,
        silentNotifiedAt: null,
        sbomTool: inventory.sbomTool ?? null,
        newestBase: inventory.newestBase ?? Prisma.DbNull,
      },
    })
    await createAuditLog({
      ...audit,
      action: "asset_imported", target: asset.name || hostname,
      detail: `packages: ${incomingPackages.length} (added: ${toCreate.length}, removed: ${toDelete.length}, upgraded: ${supersededVersions.filter((s) => s.successor).length})`,
    })
    return withScan({ ...asset, updated: true }, 200)
  }

  // New asset
  const asset = await prisma.asset.create({
    omit: { newestBase: true },
    data: {
      name: name ?? hostname,
      hostname,
      assetType,
      osId: inventory.os?.id ?? "unknown",
      osVersionId: inventory.os?.versionId ?? "unknown",
      osName: inventory.os?.name ?? "Unknown",
      scannedAt: inventory.scannedAt ? new Date(inventory.scannedAt) : null,
      inventoryAt: inventory.collectedAt ? new Date(inventory.collectedAt) : null,
      scheduledSeenAt: inventory.schedule ? new Date() : null,
      scheduledApply: inventory.schedule?.apply ?? null,
      sbomTool: inventory.sbomTool ?? null,
      newestBase: inventory.newestBase ?? Prisma.DbNull,
      packages: { create: incomingPackages },
      installedPrograms: { createMany: { data: installedPrograms } },
    },
  })

  await createAuditLog({
    ...audit,
    action: "asset_imported", target: asset.name || hostname,
    detail: `packages: ${incomingPackages.length}`,
  })
  return withScan(asset, 201)

  // Responds with the import result: at once, with the scan queued, or with ?scan=true
  // once the scan has run. If that one fails (heretix-api unreachable, say) it is a 502,
  // so a CI job fails, even though the import itself is committed — re-running the job is safe, since
  // re-importing the same inventory changes nothing.
  async function withScan<T extends { id: string; name: string; hostname: string }>(result: T, status: number) {
    if (!scanAfterImport) return NextResponse.json({ ...result, scan: await queueScanAfterImport(result, audit) }, { status })
    // The import stands; the scan waits for the pause to be lifted, and the answer says so.
    if (await areAutoScansPaused()) {
      return NextResponse.json({ ...result, scan: SCAN_PAUSED }, { status })
    }
    try {
      const { newAlerts, resolvedAlerts, heldAlerts, cutPackages } = await scanAsset(result.id)
      await createAuditLog({
        ...audit,
        action: "asset_scanned", target: result.name || result.hostname,
        detail: scanAuditDetail({ newAlerts, resolvedAlerts, heldAlerts, cutPackages }),
      })
      return NextResponse.json({ ...result, scan: { newAlerts, resolvedAlerts, heldAlerts, cutPackages } }, { status })
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unknown error"
      return NextResponse.json({ ...result, error: `Imported, but the scan failed: ${message}` }, { status: 502 })
    }
  }
})

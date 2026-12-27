import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { createAuditLog } from "@/lib/audit"
import { withApiErrorHandling } from "@/lib/api-handler"
import { buildPURL } from "@/lib/purl"
import { isVexJustification } from "@/lib/vex"
import { versionWithEpoch, vexRefResolver } from "@/lib/vex-refs"
import { importBodyMaxBytes, readJsonBody } from "@/lib/request-body"
import { syncDueDates } from "@/lib/sla-dates"

type VexVersionEntry = {
  version?: string
  range?: string
  status?: string
}

type VexEntry = {
  id?: string
  affects?: { ref?: string; versions?: VexVersionEntry[] }[]
  analysis?: { state?: string; justification?: string; detail?: string }
}

export const POST = withApiErrorHandling("vex.import", async (req: NextRequest) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  // Required: a VEX statement is a judgment about a product's deployment, not a
  // fact about a package+version in the abstract — of the nine CycloneDX
  // justifications, only code_not_present and protected_by_compiler describe the
  // build itself, and even those aren't applied without a human clicking "Apply"
  // when reused from the alert detail panel's own suggestion feature. Importing
  // without an asset previously applied every matching statement to every asset
  // sharing that package+version+CVE, silently overriding judgments elsewhere.
  const assetId = req.nextUrl.searchParams.get("assetId")
  if (!assetId) {
    return NextResponse.json({ error: "assetId is required — import VEX from an asset's page" }, { status: 400 })
  }

  const body = await readJsonBody(req, importBodyMaxBytes())
  if (body.bomFormat !== "CycloneDX") {
    return NextResponse.json({ error: "Only CycloneDX VEX format is supported" }, { status: 400 })
  }

  const vulnerabilities: VexEntry[] = body.vulnerabilities ?? []
  const source: string = body.serialNumber ?? "imported"
  const userName = session.user?.name ?? session.user?.email ?? "Unknown"

  const resolveRef = vexRefResolver(body)

  /** Alerts that were closed and are active again: their due date was not kept up to date. */
  const reopened: string[] = []
  let applied = 0, skipped = 0, notFound = 0, unsupportedRange = 0

  try {
    for (const vuln of vulnerabilities) {
      const cveId = vuln.id
      const state = vuln.analysis?.state
      const justification = vuln.analysis?.justification ?? null

      // Skip: no ID, no state, or "affected" (default assumption, not actionable; CycloneDX's
      // "exploitable" ends up in the default below)
      if (!cveId || !state || state === "affected") { skipped++; continue }

      // Map VEX state → heretix status + ignore reason. false_positive must be
      // handled here or a document produced by our own exporter would lose those
      // statements on re-import.
      let newStatus: string
      let newIgnoreReason: string | null = null
      switch (state) {
        case "not_affected":        newStatus = "ignored"; newIgnoreReason = "not_affected"; break
        case "false_positive":      newStatus = "ignored"; newIgnoreReason = "false_positive"; break
        // CycloneDX's names, then those of OpenVEX and CSAF, which some documents carry over.
        case "resolved":
        case "resolved_with_pedigree":
        case "fixed":               newStatus = "resolved"; break
        case "in_triage":
        case "under_investigation": newStatus = "in_progress"; break
        default:                    skipped++; continue
      }

      const newVexJustification = state === "not_affected" ? justification : null

      // not_affected without one of the CycloneDX justifications cannot be represented, and would be
      // rejected by our own PATCH validation; treat it as unusable rather than
      // storing an ignore decision that the exporter would then drop.
      if (state === "not_affected" && !isVexJustification(justification)) { skipped++; continue }

      for (const affect of vuln.affects ?? []) {
        if (!affect.ref) { skipped++; continue }

        const parsed = resolveRef(affect.ref)
        if (!parsed) { skipped++; continue }

        // The affected versions live either inline in the PURL or, as vendor
        // documents overwhelmingly do, enumerated under affects[].versions[].
        // Only exact versions are matched; `range` uses the VERS syntax, which
        // needs per-ecosystem comparison to evaluate and is reported rather than
        // guessed at, since a wrong guess would silently suppress a real finding.
        const versions: string[] = []
        if (affect.versions?.length) {
          for (const v of affect.versions) {
            // status defaults to "affected" when omitted
            if (v.status && v.status !== "affected") { skipped++; continue }
            if (v.version) { versions.push(versionWithEpoch(v.version, parsed)); continue }
            if (v.range) { unsupportedRange++; continue }
            skipped++
          }
        } else if (parsed.version) {
          versions.push(parsed.version)
        } else {
          skipped++
        }

        for (const version of versions) {
          // pkg:generic is what the export writes for everything without a PURL type of its own
          // (an appliance, a Microsoft product, a package of no known ecosystem), so it names no
          // ecosystem to look for: any alert that would be exported that way is meant, and none of
          // an npm or OS package that happens to share the name.
          const generic = parsed.type === "generic"
          const where = {
            assetId,
            externalId: cveId,
            packageName: parsed.name,
            packageVersion: version,
            ...(parsed.ecosystem && !generic ? { ecosystem: parsed.ecosystem } : {}),
          }

          const found = await prisma.alert.findMany({
            where,
            select: { id: true, status: true, vexJustification: true, ignoreReason: true, ecosystem: true },
          })
          const alerts = generic
            ? found.filter((a) => buildPURL(parsed.name, version, a.ecosystem).startsWith("pkg:generic/"))
            : found

          if (alerts.length === 0) { notFound++; continue }

          for (const alert of alerts) {
            if (
              alert.status === newStatus &&
              alert.vexJustification === newVexJustification &&
              alert.ignoreReason === newIgnoreReason
            ) {
              skipped++; continue
            }

            await prisma.alert.update({
              where: { id: alert.id },
              data: {
                status: newStatus,
                vexJustification: newVexJustification,
                ignoreReason: newIgnoreReason,
                // An imported judgment replaces a "reopen once fixed" acceptance,
                // and the scan's own role-based not-affected call.
                reopenOnFix: false,
                notApplicableByScan: false,
                ...(newStatus === "resolved" ? { resolvedAt: new Date() } : {}),
                ...(newStatus !== "resolved" && alert.status === "resolved" ? { resolvedAt: null } : {}),
              },
            })

            await prisma.alertEvent.create({
              data: {
                alertId: alert.id,
                type: "vex_imported",
                data: {
                  source,
                  userName,
                  state,
                  from: alert.status,
                  to: newStatus,
                  ...(newIgnoreReason ? { ignoreReason: newIgnoreReason } : {}),
                  ...(justification ? { justification } : {}),
                },
              },
            })

            if (newStatus === "in_progress" && alert.status !== "open") reopened.push(alert.id)
            applied++
          }
        }
      }
    }
  } finally {
    // Also when a broken entry stops the import midway: what was applied until then stays.
    if (applied > 0) {
      await syncDueDates({ alertIds: reopened })
      const asset = await prisma.asset.findUnique({ where: { id: assetId }, select: { name: true, hostname: true } })
      await createAuditLog({
        userId: session.user?.id ?? null,
        userEmail: session.user?.email ?? null,
        action: "vex_imported",
        target: asset?.name || asset?.hostname,
        detail: `Document ${String(source).slice(0, 200)}: ${applied} applied, ${skipped} skipped, ${notFound} not found, ${unsupportedRange} with an unsupported version range`,
      })
    }
  }

  return NextResponse.json({ applied, skipped, notFound, unsupportedRange })
})

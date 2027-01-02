/**
 * What building an image again would clear. `heretix-cli collect --check-rebuild` puts into the SBOM
 * the versions an image's packages have in the newest build of its base image; the scan asks
 * heretix-api about those versions as well, and an alert whose vulnerability is not among the findings
 * of the newer one is cleared by a rebuild.
 *
 * The versions are searched, not compared with the alert's fixed version: a newer base can be on
 * another release line (Alpine 3.24 to 3.25, Go 1.26 to 1.27), where a higher version can still have
 * the vulnerability.
 *
 * It comes from an SBOM, which anyone with an import token can send, so it is only shown: no alert is
 * closed or set aside by it. The scan of the rebuilt image does that.
 */
import { batchSearch, type BatchPackage, type NoDataEcosystem, type UnknownBuild } from "@/lib/heretix-api"
import { isUnsearchableEcosystem } from "@/lib/no-data"
import type { RemediationAlertInput } from "@/lib/remediation"
import { isCompleteBatchResult } from "@/lib/scan-resolve"

/** A package of the image, and what it is in the newest base. */
export type NewestBasePackage = {
  name: string
  installed: string
  version: string
  ecosystem: string
  sourcePackage?: string
  sourceVersion?: string
}

export type NewestBase = {
  /** The base image's tag: "node:22-slim". */
  name: string
  /** When its newest build was made; null when the image does not say. */
  built: string | null
  packages: NewestBasePackage[]
  /**
   * By packageKey, the ids of the vulnerabilities the newest base's version still has. A package that
   * could not be judged is missing. null until a scan has asked.
   */
  left: Record<string, string[]> | null
}

const BATCH_SIZE = 1000

const packageKey = (name: string, version: string) => JSON.stringify([name, version])

/** A stored value read back; null for anything else. */
export function parseNewestBase(value: unknown): NewestBase | null {
  const v = value as NewestBase | null
  if (!v || typeof v !== "object" || typeof v.name !== "string" || !Array.isArray(v.packages)) return null
  return {
    name: v.name,
    built: typeof v.built === "string" ? v.built : null,
    packages: v.packages,
    left: v.left && typeof v.left === "object" ? v.left : null,
  }
}

/** Asks heretix-api about the newest base's versions: NewestBase.left. */
export async function searchNewestBase(base: NewestBase): Promise<Record<string, string[]>> {
  const packages = base.packages.filter((p) => p.ecosystem !== "" && !isUnsearchableEcosystem(p.ecosystem))
  const found = new Map<string, string[]>()
  const skipEcosystems = new Set<string>()
  const skipBuilds = new Set<string>()
  const onCoverage = (noData: NoDataEcosystem[], unknown: UnknownBuild[] = []) => {
    for (const n of noData) skipEcosystems.add(n.ecosystem)
    for (const u of unknown) skipBuilds.add(packageKey(u.package, u.version))
  }
  for (let i = 0; i < packages.length; i += BATCH_SIZE) {
    const results = await batchSearch(
      packages.slice(i, i + BATCH_SIZE).map((p): BatchPackage => ({
        package: p.name, version: p.version, ecosystem: p.ecosystem,
        ...(p.sourcePackage && { sourcePackage: p.sourcePackage }),
        ...(p.sourceVersion && { sourceVersion: p.sourceVersion }),
      })),
      // Unfixed findings are asked for whatever the setting says: one left out would read as cleared.
      onCoverage,
    )
    for (const r of results) {
      if (!isCompleteBatchResult(r)) continue
      found.set(packageKey(r.package, r.version), r.vulnerabilities.flatMap((v) => [v.externalId || v.id, ...(v.aliases ?? [])]))
    }
  }
  const left: Record<string, string[]> = {}
  const unknown = new Set<string>()
  for (const p of base.packages) {
    const key = packageKey(p.name, p.installed)
    const now = packageKey(p.name, p.version)
    const ids = found.get(now)
    if (!ids || skipEcosystems.has(p.ecosystem) || skipBuilds.has(now)) unknown.add(key)
    else left[key] = [...new Set([...(left[key] ?? []), ...ids])]
  }
  for (const key of unknown) delete left[key]
  return left
}

export type Rebuild = { base: string; clears: (alert: RemediationAlertInput) => boolean }

/** Which alerts a rebuild on the newest base clears; null when it has not been compared. */
export function rebuildOf(base: NewestBase | null): Rebuild | null {
  const left = base?.left
  if (!left) return null
  const ids = new Map(Object.entries(left).map(([key, list]) => [key, new Set(list)]))
  return {
    base: base.name,
    clears: (a) => {
      if (!a.fixedVersion || !a.externalId) return false
      const still = ids.get(packageKey(a.packageName, a.packageVersion))
      return still !== undefined && !still.has(a.externalId)
    },
  }
}

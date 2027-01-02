import { buildPURL, OS_PURL_TYPES, parsePURL, type ParsedPURL } from "@/lib/purl"
import { installedProgramsOf, isInstalledProgram } from "@/lib/installed-programs"
import { classifyNonRuntime } from "@/lib/non-runtime"
import type { NewestBase, NewestBasePackage } from "@/lib/newest-base"

export type CycloneDXComponent = {
  "bom-ref"?: string
  type?: string
  name?: string
  version?: string
  description?: string
  purl?: string
  scope?: string
  licenses?: CycloneDXLicenseChoice[]
  supplier?: { name?: string }
  properties?: { name: string; value: string }[]
}

// One licenses[] item: either a single license (SPDX id, or free-text name) or
// a whole SPDX expression.
type CycloneDXLicenseChoice = {
  license?: { id?: string; name?: string }
  expression?: string
}

type CycloneDXDependency = {
  ref: string
  dependsOn?: string[]    // CycloneDX 1.6 field name
  dependencies?: string[] // fallback for older format
}

type CycloneDXTool = { vendor?: string; author?: string; name?: string; version?: string }

export type CycloneDXBom = {
  metadata?: {
    component?: { "bom-ref"?: string; name?: string; version?: string; type?: string; purl?: string; properties?: { name: string; value: string }[] }
    timestamp?: string
    properties?: { name: string; value: string }[]
    // CycloneDX <1.5 (heretix-cli): a flat array. 1.5+ (Syft, Trivy, cdxgen): wrapped in `components`.
    tools?: CycloneDXTool[] | { components?: CycloneDXTool[] }
  }
  components?: CycloneDXComponent[]
  dependencies?: CycloneDXDependency[]
}

// bom.dependencies cross-references components by bom-ref, not purl — the two
// are usually identical (heretix-cli always sets bom-ref = purl), but a scanner
// is free to make them differ. Syft does exactly that to disambiguate same-purl
// components: bom-ref carries an internal "package-id" query param that purl
// doesn't, so joining on purl silently finds nothing and every package looks
// dependency-free.
function componentRef(c: { "bom-ref"?: string; purl?: string }): string | undefined {
  return c["bom-ref"] ?? c.purl
}

/**
 * CycloneDX component types that describe something other than an installed
 * package, and so must not become Package rows.
 *
 * Scanners put more than packages in `components`: Syft's container scan emits a
 * "file" entry per file in the image and an "operating-system" entry for the
 * distro itself, neither of which carries a purl. Left in, the file entries fill
 * the Packages tab with paths, and the operating-system entry — which does have a
 * version — gets sent to heretix-api as a package named e.g. "alpine", inviting
 * matches against something unrelated.
 *
 * An allowlist would be the wrong shape here: "library" covers most of what
 * scanners emit, but cdxgen also types entries as "framework", and a scanner is
 * free to use "application" for a packaged app. Excluding only what is definitely
 * not a package keeps an unfamiliar type from being silently dropped.
 */
const NON_PACKAGE_COMPONENT_TYPES = new Set([
  "file",
  "operating-system",
  "container",
  "device",
  "firmware",
  "platform",
  "device-driver",
  "machine-learning-model",
  "data",
  "cryptographic-asset",
])

function isPackageComponent(c: CycloneDXComponent): boolean {
  if (isInstalledProgram(c)) return false
  if (c.type && NON_PACKAGE_COMPONENT_TYPES.has(c.type)) return false
  // gpg-pubkey entries record an imported RPM signing key, not an installed
  // package — no real version, never in any advisory. Trivy and Syft both
  // list them; heretix-cli drops them at collection time.
  if (c.name === "gpg-pubkey" && c.purl?.startsWith("pkg:rpm/")) return false
  // No purl and no version is not something a vulnerability lookup can act on;
  // it is a component the scanner listed for provenance, not an installed package.
  return !!c.purl || !!c.version
}

function property(c: Pick<CycloneDXComponent, "properties">, name: string): string | undefined {
  return c.properties?.find(p => p.name === name)?.value
}

/**
 * The name and ecosystem a component is stored and searched under. Normally
 * both come from its purl. The exceptions are products heretix-cli reports by
 * name, whose purl type is "generic", which nothing matches; heretix-api
 * matches them on the bare product name, which is the component name:
 *   - "advisory": a vendor product for the advisory search (today the Windows
 *     Server release, pkg:generic/microsoft/Windows%20Server%202022). Stored this
 *     way it is the same row a manually added advisory product makes.
 *   - "product": a runtime found outside any package manager (Node.js or Python
 *     built from source under /usr/local), named as its heretix-api catalog entry
 *     and searched in NVD and the CVE records.
 */
const NAMED_PRODUCT_ECOSYSTEMS = new Set(["advisory", "product"])

function componentIdentity(c: CycloneDXComponent, parsed: ParsedPURL | null): { name: string; ecosystem: string } {
  const ecosystem = property(c, "heretix:ecosystem")
  if (ecosystem && NAMED_PRODUCT_ECOSYSTEMS.has(ecosystem) && c.name) {
    return { name: c.name, ecosystem }
  }
  return { name: parsed?.name ?? c.name ?? "", ecosystem: parsed?.ecosystem ?? "unknown" }
}

/**
 * Where each distro's own package manager installs language libraries, per
 * ecosystem. A scanner that catalogs installed language packages (Syft's
 * python/javascript/gemspec/java catalogers) reports these a second time, as
 * PyPI/npm/RubyGems/Maven packages at their upstream version — alongside the
 * rpm/deb that actually installed them (python3-urllib3 1.26.5-8.el9_8 is also
 * listed as urllib3 1.26.5). Matched as a language package, that upstream
 * version knows nothing of the fixes the distro backports into its own
 * release, so the finding is either a false positive or a duplicate of what the
 * OS package's own advisory already covers.
 *
 * Go binaries are deliberately absent: /usr/bin is also where an image's own
 * build copies its binaries, so a path there says nothing about who put it.
 */
const OS_MANAGED_LANGUAGE_PATHS: Record<string, RegExp> = {
  PyPI: /^\/usr\/lib(64)?\/python3[^/]*\/(site|dist)-packages\//,
  npm: /^\/usr\/(lib\/node_modules|share\/nodejs)\//,
  RubyGems: /^\/usr\/share\/(gems|rubygems-integration)\/|^\/usr\/lib\/ruby\/gems\/[^/]+\/specifications\/default\//,
  Maven: /^\/usr\/(share\/java|lib\/java|lib\/jvm)\//,
}

/**
 * Distros where the paths above belong to the OS package manager alone: their
 * pip, npm and gem install into /usr/local instead (RHEL's site.py/sysconfig
 * patch, /etc/npmrc prefix and rbconfig sitedir; Debian's dist-packages split).
 * RHEL rebuilds carry the same patches. Alpine is left out on purpose — its pip
 * and npm install into /usr/lib like its own packages do, so the path can't
 * tell the two apart there.
 */
const OS_MANAGED_PATH_DISTROS = new Set(["rhel", "centos", "rocky", "almalinux", "ol", "fedora", "debian", "ubuntu"])

function isOsManagedLanguagePackage(c: CycloneDXComponent, ecosystem: string): boolean {
  const pattern = OS_MANAGED_LANGUAGE_PATHS[ecosystem]
  const path = property(c, "syft:location:0:path")
  return !!pattern && !!path && pattern.test(path)
}

// "openssl-3.0.7-24.el9.src.rpm" → "openssl": the name is everything before the
// last two hyphen-separated fields (version and release), which never contain one.
function sourceRpmName(sourceRpm: string): string | null {
  const parts = sourceRpm.replace(/\.src\.rpm$/, "").split("-")
  return parts.length > 2 ? parts.slice(0, -2).join("-") : null
}

/**
 * The upstream source package a binary OS package was split from (dpkg
 * Source:, rpm SourceRpm, apk o:) — used only to group sibling findings in the
 * Alerts table UI, never in alert identity or matching. Each scanner records it
 * under its own property namespace; heretix-cli also sets it to the package's
 * own name when there's no separate source package, and that's mirrored here
 * for OS packages so a SBOM's origin doesn't change how its alerts group.
 */
function sourcePackageOf(c: CycloneDXComponent, name: string, isOsPackage: boolean): string | null {
  const explicit =
    property(c, "heretix:source-package") ??
    property(c, "aquasecurity:trivy:SrcName") ??
    property(c, "syft:metadata:source") ??        // dpkg
    property(c, "syft:metadata:originPackage")    // apk
  if (explicit) return explicit
  const sourceRpm = property(c, "syft:metadata:sourceRpm")
  if (sourceRpm) return sourceRpmName(sourceRpm) ?? name
  return isOsPackage ? name : null
}

/**
 * The source package's version, when the SBOM says it differs from the binary's
 * own (dpkg "Source: lvm2 (2.03.31-2)" on dmsetup 2:1.02.205-2). heretix-api
 * compares it with the Debian, Ubuntu and Alpine advisories, which give source
 * versions. Read for OS packages only.
 */
function sourceVersionOf(c: CycloneDXComponent, isOsPackage: boolean): string | null {
  if (!isOsPackage) return null
  return property(c, "heretix:source-version") ?? property(c, "syft:metadata:sourceVersion") ?? trivyDebSourceVersion(c) ?? null
}

/**
 * Trivy gives a deb's source version in three parts: `SrcEpoch` (only when the source has
 * one), `SrcVersion` (the upstream version, "2.41") and `SrcRelease` (the Debian revision,
 * "5"). Put back together they are what dpkg's `Source: util-linux (2.41-5)` says, and what
 * the Debian and Ubuntu advisories use. Only a source version that differs from the binary's
 * own is kept, as for the other scanners: bsdutils 1:2.41-5 is built from util-linux 2.41-5,
 * and compared by its own version, with the epoch, it would read as newer than any fix.
 * RPM and apk are left alone: heretix-api does not take a source version for RPM, and an
 * apk's is its own version.
 */
function trivyDebSourceVersion(c: CycloneDXComponent): string | null {
  if (!c.purl?.startsWith("pkg:deb/")) return null
  const version = property(c, "aquasecurity:trivy:SrcVersion")
  if (!version) return null
  const release = property(c, "aquasecurity:trivy:SrcRelease")
  const epoch = property(c, "aquasecurity:trivy:SrcEpoch")
  const source = `${epoch ? `${epoch}:` : ""}${version}${release ? `-${release}` : ""}`
  return source === c.version ? null : source
}

/**
 * The component's license strings, as written: heretix-cli puts an SPDX id in
 * license.id, an SPDX expression in expression, and anything else (rpm's
 * "GPLv2+ and MIT") in license.name; other scanners use the same three fields.
 */
function licensesOf(c: CycloneDXComponent): string[] {
  const out: string[] = []
  for (const choice of c.licenses ?? []) {
    const value = (choice.expression ?? choice.license?.id ?? choice.license?.name)?.trim()
    if (value && !out.includes(value)) out.push(value)
  }
  return out
}

/**
 * Finds the packages the BOM's root depends on directly, for SBOMs without
 * heretix-cli's per-component `heretix:direct` property.
 *
 * Returns the direct set plus every package reachable from it, so the caller can
 * tell "indirect" (reachable, not direct) apart from "unknown" (not reached at
 * all). Scanners don't all hang packages directly off the root: Trivy inserts a
 * node per lockfile ("pnpm-lock.yaml", type application, no purl) and one for the
 * OS between the root and the packages. Lockfile nodes are walked through, since
 * a lockfile's own top-level entries are exactly the project's direct
 * dependencies.
 *
 * Two kinds of intermediate node are deliberately not walked through, leaving
 * their packages unclassified rather than guessed at:
 *  - the operating-system node — Trivy lists the OS packages nothing else
 *    depends on there, which says nothing about whether someone installed them
 *    on purpose (the same reasoning that leaves Syft's OS packages unclassified);
 *  - a node whose packages have no dependency edges of their own — Trivy's
 *    installed-package scans ("node-pkg", "python-pkg", ...) list every package
 *    found flat under one node, with no lockfile to say which were asked for.
 */
function classifyFromDependencyGraph(
  bom: CycloneDXBom,
  depsMap: Map<string, string[]>,
  componentsByRef: Map<string, CycloneDXComponent>,
): { direct: Set<string>; reachable: Set<string> } {
  const direct = new Set<string>()
  const reachable = new Set<string>()
  const rootRef = bom.metadata?.component ? componentRef(bom.metadata.component) : undefined
  if (!rootRef) return { direct, reachable }

  const isPackageRef = (ref: string) => {
    const c = componentsByRef.get(ref)
    return !!c && isPackageComponent(c)
  }

  const visitedNodes = new Set<string>([rootRef])
  const collectDirect = (nodeRef: string) => {
    const children = depsMap.get(nodeRef) ?? []
    const packageChildren = children.filter(isPackageRef)
    const hasGraph = nodeRef === rootRef || packageChildren.some(ref => (depsMap.get(ref)?.length ?? 0) > 0)
    if (hasGraph) for (const ref of packageChildren) direct.add(ref)
    for (const ref of children) {
      if (isPackageRef(ref) || visitedNodes.has(ref)) continue
      visitedNodes.add(ref)
      if (componentsByRef.get(ref)?.type === "operating-system") continue
      collectDirect(ref)
    }
  }
  collectDirect(rootRef)

  const queue = [...direct]
  while (queue.length) {
    const ref = queue.pop()!
    if (reachable.has(ref)) continue
    reachable.add(ref)
    for (const dep of depsMap.get(ref) ?? []) if (isPackageRef(dep)) queue.push(dep)
  }
  return { direct, reachable }
}

// Returns "name version" (or just "name") for the first tool listed in
// metadata.tools, in whichever of the two CycloneDX shapes it comes in.
function extractSbomTool(bom: CycloneDXBom): string | null {
  const tools = bom.metadata?.tools
  if (!tools) return null
  const list = Array.isArray(tools) ? tools : (tools.components ?? [])
  const name = list[0]?.name
  if (!name) return null
  const version = list[0]?.version
  return version ? `${name} ${version}` : name
}

/** heretix-cli's heretix:in-use property: "true", "false", or absent (not determined). */
function inUseOf(c: CycloneDXComponent): boolean | null {
  const v = property(c, "heretix:in-use")
  return v === "true" ? true : v === "false" ? false : null
}

/** heretix-cli's heretix:scheduled on the SBOM itself: the host reports every night (heretix-cli schedule), and whether it applies updates too. */
function scheduleOf(bom: CycloneDXBom): { apply: "kev" | null } | null {
  const props: unknown = bom.metadata?.properties
  const has = (name: string, value: string) => Array.isArray(props) && props.some((p) => p?.name === name && p.value === value)
  if (!has("heretix:scheduled", "true")) return null
  return { apply: has("heretix:scheduled-apply", "kev") ? "kev" : null }
}

// Longer is no image name or package version, and would only be stored and shown.
const MAX_BASE_TEXT = 255

/** What heretix-cli collect --check-rebuild recorded of the newest build of the image's base. */
function newestBaseOf(bom: CycloneDXBom, packages: NewestBasePackage[]): NewestBase | null {
  const target = bom.metadata?.component
  if (target?.type !== "container") return null
  const name = property(target, "heretix:newest-base")?.trim()
  if (!name || name.length > MAX_BASE_TEXT) return null
  return { name, built: collectionTime(property(target, "heretix:newest-base-built")), packages, left: null }
}

/** The SBOM's timestamp, or null when it has none or one that is no date the database can hold. */
function collectionTime(timestamp: unknown): string | null {
  if (typeof timestamp !== "string") return null
  const time = new Date(timestamp)
  const year = time.getUTCFullYear() // NaN for no date at all
  return year >= 1970 && year <= 9999 ? time.toISOString() : null
}

/**
 * Converts a CycloneDX SBOM (heretix-cli, Syft, Trivy, cdxgen) into the
 * inventory shape the asset import path consumes (the same shape heretix-cli's
 * old inventory.json had, which is no longer accepted as an upload).
 */
export function convertCycloneDXToInventory(bom: CycloneDXBom) {
  const components = bom.components ?? []

  // An empty name needs the same fallback as a missing one, since hostname is @unique.
  const hostname = bom.metadata?.component?.name?.trim() || "unknown"

  // Prefer an explicit "operating-system" component (Syft, Trivy, and cdxgen all
  // emit one) for OS info. metadata.component.version describes the scanned
  // artifact itself, not its OS — e.g. Syft sets it to a Bitnami image's own
  // version ("10" for bitnami/drupal:10), which isn't the OS at all. heretix-cli's
  // own SBOMs are the exception: they carry no operating-system component and put
  // the OS name in metadata.component.version instead, so that's the fallback.
  const osComponent = components.find(c => c.type === "operating-system")
  const osId = osComponent?.name ?? ""
  const osVersionId = osComponent?.version ?? ""
  const osName = osComponent
    ? (osComponent.description || `${osComponent.name ?? ""} ${osComponent.version ?? ""}`.trim())
    : (bom.metadata?.component?.version ?? "")
  // For an OS package whose purl has no distro qualifier, the operating-system
  // component still says which distro the whole SBOM describes.
  const fallbackDistro = osId && osVersionId ? `${osId}-${osVersionId}` : undefined
  const detectOsManaged = OS_MANAGED_PATH_DISTROS.has(osId.toLowerCase())
  // A container image another scanner listed: its kernel and build-tooling OS
  // packages are tagged here as heretix-cli tags them (lib/non-runtime.ts). Not
  // for a host or a directory, where they may well run, nor for heretix-cli's
  // own SBOM, which carries its tags already.
  const classifyNonRuntimeHere =
    bom.metadata?.component?.type === "container" && !(extractSbomTool(bom) ?? "").startsWith("heretix-cli")

  // Build a ref → deps map from the bom.dependencies section.
  // CycloneDX 1.6 uses "dependsOn"; older tooling may use "dependencies".
  const depsMap = new Map<string, string[]>()
  for (const dep of bom.dependencies ?? []) {
    const depList = dep.dependsOn ?? dep.dependencies ?? []
    if (dep.ref && depList.length) {
      depsMap.set(dep.ref, depList)
    }
  }

  const componentsByRef = new Map<string, CycloneDXComponent>()
  for (const c of components) {
    const ref = componentRef(c)
    if (ref) componentsByRef.set(ref, c)
  }

  // dependsOn entries are refs too, so resolve each one back to a normalized,
  // qualifier-free PURL — built the same way (buildPURL) the dependency graph
  // reconstructs one from a Package row's name/version/ecosystem. The
  // component's own raw purl won't do: OS packages carry distro/arch/upstream
  // qualifiers Package rows don't store, so a raw-purl match would silently
  // fail there exactly like the unresolved ref did.
  const refToPurl = new Map<string, string>()
  for (const c of components) {
    const ref = componentRef(c)
    if (!ref || !c.purl) continue
    const parsed = parsePURL(c.purl, fallbackDistro)
    if (!parsed) continue
    const { name, ecosystem } = componentIdentity(c, parsed)
    refToPurl.set(ref, buildPURL(name, c.version ?? "", ecosystem))
  }

  // Fallback when the heretix:direct property is absent (SBOMs from Syft, Trivy, cdxgen, etc.)
  const graph = classifyFromDependencyGraph(bom, depsMap, componentsByRef)

  // The OS packages of the newest base can be of a later release than the image's own.
  const newestOsEcosystem = bom.metadata?.component ? property(bom.metadata.component, "heretix:newest-base-ecosystem") : undefined
  const inNewestBase: NewestBasePackage[] = []

  const seenPackageKeys = new Set<string>()
  const packages = components.filter(isPackageComponent).map(c => {
    const parsed = c.purl ? parsePURL(c.purl, fallbackDistro) : null
    const { name, ecosystem } = componentIdentity(c, parsed)
    const ref = componentRef(c)
    const directProp = property(c, "heretix:direct")
    let direct: boolean | null
    if (directProp) {
      direct = directProp === "true"
    } else if (ref && graph.direct.has(ref)) {
      direct = true
    } else if (ref && graph.reachable.has(ref)) {
      direct = false
    } else {
      direct = null
    }
    const deps = ref
      ? (depsMap.get(ref) ?? []).map(depRef => refToPurl.get(depRef) ?? depRef)
      : []
    // heretix-cli marks a kernel-header or build-toolchain OS package with
    // this property (and mirrors it into scope=excluded, same as an npm dev
    // dependency) — kept distinct from scope so the UI can tell "not shipped
    // to production" (dev-only) apart from "shipped, but never executed"
    // (kernel/build), rather than showing both as one generic "Dev-only".
    const isOsPackage = !!parsed && OS_PURL_TYPES.has(parsed.type)
    // A language package the distro installed (see OS_MANAGED_LANGUAGE_PATHS)
    // is excluded the same way: kept in the inventory, never sent to heretix-api.
    const osManaged = detectOsManaged && !isOsPackage && isOsManagedLanguagePackage(c, ecosystem)
    const sourcePackage = sourcePackageOf(c, name, isOsPackage)
    const nonRuntime = classifyNonRuntimeHere && isOsPackage ? classifyNonRuntime(name, sourcePackage) : null
    const newestVersion = property(c, "heretix:newest-base-version")
    if (newestVersion && newestVersion.length <= MAX_BASE_TEXT && c.version) {
      const newestSourceVersion = property(c, "heretix:newest-base-source-version")
      inNewestBase.push({
        name, installed: c.version, version: newestVersion,
        ecosystem: isOsPackage ? newestOsEcosystem ?? ecosystem : ecosystem,
        ...(sourcePackage && { sourcePackage }),
        ...(newestSourceVersion && { sourceVersion: newestSourceVersion }),
      })
    }
    const category = property(c, "heretix:category") ?? (osManaged ? "os-managed" : nonRuntime)
    return {
      name,
      version: c.version ?? "",
      rawVersion: c.version ?? "",
      ecosystem,
      source: "sbom",
      location: null,
      direct,
      deps,
      scope: c.scope === "excluded" || osManaged || nonRuntime ? "excluded" : null,
      category,
      sourcePackage,
      sourceVersion: sourceVersionOf(c, isOsPackage),
      licenses: licensesOf(c),
      // heretix-cli's list of the optional features installed on a Windows
      // Server, on the OS package; empty when absent (unknown).
      windowsFeatures: (property(c, "heretix:windows-features") ?? "").split(",").filter(f => f !== ""),
      // What the host's processes were doing with the package when heretix-cli
      // ran (its runtime facts, from /proc). Absent means not determined, so
      // it must not read as "not in use".
      inUse: inUseOf(c),
      usedBy: (property(c, "heretix:used-by") ?? "").split(",").filter(u => u !== ""),
      needsRestart: property(c, "heretix:needs-restart") === "true",
      restartNeededBy: (property(c, "heretix:restart-needed-by") ?? "").split(",").filter(u => u !== ""),
    }
  }).filter(p => p.name !== "").filter(p => {
    // Some scanners (Syft on Bitnami images, for one) report the same package
    // twice — via different catalogers — with byte-identical purls. Package
    // rows are unique per (assetId, name, version, ecosystem), so an
    // unfiltered duplicate breaks the nested create on a brand-new asset,
    // while an existing asset's diff silently absorbs it (incoming packages
    // are keyed through a Map there). Dedupe here so both paths agree.
    const key = `${p.ecosystem}::${p.name}::${p.version}`
    if (seenPackageKeys.has(key)) return false
    seenPackageKeys.add(key)
    return true
  })

  const type = bom.metadata?.component?.type === "container" ? "docker_image" : "host"
  const collectedAt = collectionTime(bom.metadata?.timestamp)

  return {
    version: "1.0",
    hostname,
    type,
    scannedAt: collectedAt ?? new Date().toISOString(),
    // Only the SBOM's own word: without a timestamp, when the packages were collected is not known.
    collectedAt,
    os: { id: osId, versionId: osVersionId, name: osName },
    sbomTool: extractSbomTool(bom),
    schedule: type === "host" ? scheduleOf(bom) : null,
    packages,
    newestBase: newestBaseOf(bom, inNewestBase),
    installedPrograms: installedProgramsOf(components),
  }
}

import { buildPURL } from "@/lib/purl"
import { compareVersions, maxVersion, versionFlavor, type VersionFlavor } from "@/lib/version-compare"
import type { Rebuild } from "@/lib/newest-base"
import { emptySeverityCounts, getAlertSeverityTier, type SeverityCounts, type SeverityTier } from "@/lib/severity"

/**
 * Groups an asset's open findings into the changes that would fix them, so the
 * asset page can show "update openssh (18 findings)" instead of 18 rows. Each
 * open alert lands in exactly one group. A group is display-only: nothing about
 * it is stored, and every decision is applied to the real alerts inside it.
 *
 * Findings with no fixedVersion are kept out of the actions and bundled by the
 * distro's own fix status, since no upgrade resolves them; what they need is a
 * decision (accept, or wait for the fix), not a change.
 */

export type RemediationKind =
  | "image_rebuild"    // findings the newest build of the image's base does not have (lib/newest-base.ts)
  | "os_update"        // update an OS source package
  | "direct_upgrade"   // upgrade a direct dependency that is itself vulnerable
  | "via_direct"       // a transitive finding, fixed through the direct dependencies that pull it in
  | "go_rebuild"       // Go standard library: rebuild the binaries with a newer Go
  | "package_update"   // a package whose place in the dependency graph is unknown
  | "product_update"   // a product registered by hand (appliance firmware, software outside a package manager)

/** Said wherever the count of a rebuild is shown: what the Dockerfile does to a package is not known. */
export const REBUILD_ESTIMATE = "Based on the base image only. Packages your Dockerfile pins or updates may differ."

export type RemediationAlertInput = {
  id: string
  packageName: string
  packageVersion: string
  ecosystem: string
  sourcePackage: string | null
  fixedVersion: string | null
  fixStatus: string | null
  distroPriority: string | null
  severity: string | null
  cvssScore: number | null
  isKev: boolean
  /** The vulnerability, when known: with the source package and version it names the finding (Alert.findingKey). */
  externalId?: string
}

export type RemediationPackageInput = {
  name: string
  version: string
  ecosystem: string
  direct: boolean | null
  deps: string[]
  /** "manual" for a package added by hand or by CSV import; anything else came from an inventory. */
  source: string
  /** Whether a running process had the package loaded when it was collected (Package.inUse); null or absent when not determined. */
  inUse?: boolean | null
}

type GroupStats = {
  alertIds: string[]
  severities: SeverityCounts
  kev: number
  /** The alerts counted as findings (lib/count-unit.ts), and the known exploited ones among them. */
  findings: number
  kevFindings: number
  /** The findings per severity tier, each at its most severe alert's tier. */
  findingSeverities: SeverityCounts
  /** The worst severity tier inside, for ordering. */
  worst: SeverityTier
}

export type RemediationAction = GroupStats & {
  key: string
  kind: RemediationKind
  /** What to change: the source package, direct dependency, package name, Java release (javaRelease), or base image. */
  target: string
  /** For via_direct: the direct dependencies pulling the findings in. */
  roots: string[]
  /**
   * The version to upgrade to, for each installed package version in the group: the highest fixed
   * version among its findings, since that one also carries the fixes the lower ones stand for.
   * It is taken per installed version because two copies of a package can sit on different
   * release lines (2.0.2 and 5.0.9 each have their own target), and per package because the
   * findings of a via_direct group are in different packages. Usually this is a single entry.
   * A Java release has one for the release, named by its groupId, and one for each package that
   * has to go to another major version. Empty for an image to rebuild.
   */
  upgradeTo: { package: string; from: string; version: string }[]
  /** Distinct vulnerable packages inside. */
  packages: string[]
}

export type NoFixGroup = GroupStats & {
  key: string
  /** The distro's fix status (heretix-api's normalized value), null when none was given. */
  fixStatus: string | null
  /** How many findings carry each distro rating; "" for none. */
  distroPriorities: Record<string, number>
  /**
   * Facts that bear on living with these findings, counted over the group's
   * alerts: how many are in an OS package no other installed package depends
   * on (it could be removed without taking anything with it), and how many in
   * a package no running process had loaded when the asset was collected.
   * Facts, not a verdict: an essential package depends on nothing either.
   */
  notDependedOn: number
  notInUse: number
}

export type RemediationPlan = {
  actions: RemediationAction[]
  noFix: NoFixGroup[]
}

/** Which list of groups a group key belongs to: changes to make, no-fix groups, accepted-with-fix changes. */
export type RemediationSection = "actions" | "noFix" | "accepted"

export const REMEDIATION_SECTIONS: RemediationSection[] = ["actions", "noFix", "accepted"]

/**
 * A group as the Remediation tab receives it: the counts, not the alert ids. A
 * group can hold tens of thousands of alerts, so the tab asks for the ones it
 * shows a page at a time (GET /api/assets/[id]/remediation/alerts).
 */
type Summarized<T extends GroupStats> = Omit<T, "alertIds"> & { count: number }
export type RemediationActionSummary = Summarized<RemediationAction>
export type NoFixGroupSummary = Summarized<NoFixGroup>
export type RemediationPlanSummary = { actions: RemediationActionSummary[]; noFix: NoFixGroupSummary[] }

export function summarizeGroup<T extends GroupStats>({ alertIds, ...rest }: T): Summarized<T> {
  return { ...rest, count: alertIds.length } as Summarized<T>
}

export function summarizePlan(plan: RemediationPlan): RemediationPlanSummary {
  return { actions: plan.actions.map(summarizeGroup), noFix: plan.noFix.map(summarizeGroup) }
}

// OSV ecosystem prefixes for OS packages, including the legacy spellings
// lib/purl.ts still resolves. Anything else with an ecosystem is a language
// package; an empty ecosystem (an OS package whose distro wasn't known) is
// treated as an OS package too, since language packages always carry one.
const OS_ECOSYSTEM_PREFIXES = [
  "Ubuntu:", "Debian:", "AlmaLinux:", "Rocky Linux:", "Rocky:", "Alpine:",
  "Red Hat:", "CentOS:", "Oracle Linux:",
]

export function isOsEcosystem(ecosystem: string): boolean {
  return ecosystem === "" || ecosystem === "oracle-linux" || OS_ECOSYSTEM_PREFIXES.some((p) => ecosystem.startsWith(p))
}

/**
 * The source package to show next to a package or an alert: the one recorded for it (libssl3:
 * openssl), or, for a distro package that is its own source (bash, apt), its own name. A language
 * package, or a product registered by hand (no ecosystem), has none.
 */
export function sourcePackageToShow(p: { name: string; ecosystem: string; sourcePackage?: string | null }): string | null {
  if (p.sourcePackage) return p.sourcePackage
  return p.ecosystem !== "" && isOsEcosystem(p.ecosystem) ? p.name : null
}

const TIER_RANK: Record<SeverityTier, number> = { critical: 0, high: 1, medium: 2, low: 3, na: 4 }

function newStats(): GroupStats {
  return { alertIds: [], severities: emptySeverityCounts(), kev: 0, findings: 0, kevFindings: 0, findingSeverities: emptySeverityCounts(), worst: "na" }
}

// The findings seen in each group so far (with the tier each is counted at), kept beside it
// so a plan stays plain data.
const seenFindings = new WeakMap<GroupStats, { all: Map<string, SeverityTier>; kev: Set<string> }>()

function addToStats(stats: GroupStats, alert: RemediationAlertInput) {
  const tier = getAlertSeverityTier(alert.severity, alert.cvssScore)
  stats.alertIds.push(alert.id)
  stats.severities[tier]++
  if (alert.isKev) stats.kev++
  let seen = seenFindings.get(stats)
  if (!seen) seenFindings.set(stats, (seen = { all: new Map(), kev: new Set() }))
  const finding = alert.externalId === undefined
    ? alert.id
    : [alert.sourcePackage ?? alert.packageName, alert.packageVersion, alert.externalId].join("\u001f")
  const counted = seen.all.get(finding)
  if (counted === undefined) {
    seen.all.set(finding, tier)
    stats.findings++
    stats.findingSeverities[tier]++
  } else if (TIER_RANK[tier] < TIER_RANK[counted]) {
    // A more severe alert of the same finding: the finding moves up a tier.
    seen.all.set(finding, tier)
    stats.findingSeverities[counted]--
    stats.findingSeverities[tier]++
  }
  if (alert.isKev && !seen.kev.has(finding)) { seen.kev.add(finding); stats.kevFindings++ }
  if (TIER_RANK[tier] < TIER_RANK[stats.worst]) stats.worst = tier
}

/**
 * Orders the alerts inside a group: KEV first, then by severity tier, then by
 * CVSS score, highest first (no score last), with the id as a stable tiebreak.
 */
type UrgencyKey = { isKev: boolean; severity?: string | null; cvssScore: number | null; externalId: string }

export function compareAlertUrgency(a: UrgencyKey, b: UrgencyKey): number {
  return (b.isKev ? 1 : 0) - (a.isKev ? 1 : 0)
    || TIER_RANK[getAlertSeverityTier(a.severity, a.cvssScore)] - TIER_RANK[getAlertSeverityTier(b.severity, b.cvssScore)]
    || (b.cvssScore ?? -1) - (a.cvssScore ?? -1)
    || a.externalId.localeCompare(b.externalId)
}

/** KEV first, then the worst severity, then the most findings. */
function byUrgency(a: GroupStats, b: GroupStats): number {
  return (b.kev > 0 ? 1 : 0) - (a.kev > 0 ? 1 : 0)
    || TIER_RANK[a.worst] - TIER_RANK[b.worst]
    || b.alertIds.length - a.alertIds.length
}

/**
 * The direct dependencies a package is pulled in through, walking Package.deps
 * upward. Stops at the first direct package on each path; a package nothing
 * direct reaches (no dependency graph in the SBOM) has none.
 */
function directRoots(
  purl: string,
  byPurl: Map<string, RemediationPackageInput>,
  parents: Map<string, string[]>,
): string[] {
  const roots = new Set<string>()
  const seen = new Set<string>()
  const queue = [...(parents.get(purl) ?? [])]
  while (queue.length > 0) {
    const current = queue.pop()!
    if (seen.has(current)) continue
    seen.add(current)
    const pkg = byPurl.get(current)
    if (pkg?.direct === true) {
      roots.add(pkg.name)
      continue
    }
    queue.push(...(parents.get(current) ?? []))
  }
  return [...roots].sort()
}

type FixCandidate = { package: string; from: string; version: string; flavor: VersionFlavor }

function upgradeTargets(kind: RemediationKind, candidates: FixCandidate[]): RemediationAction["upgradeTo"] {
  // The binaries of one OS source package are updated together, and the findings of a via_direct
  // group sit in different packages that each need their own target; elsewhere a group is one package.
  const perPackage = kind === "via_direct"
  const buckets = new Map<string, FixCandidate[]>()
  for (const c of candidates) {
    const key = perPackage ? `${c.package}\u0000${c.from}` : c.from
    const list = buckets.get(key)
    if (list) list.push(c)
    else buckets.set(key, [c])
  }
  return [...buckets.values()]
    .map((list) => ({
      package: list[0].package,
      from: list[0].from,
      version: maxVersion(list.map((c) => c.version), list[0].flavor)!,
      flavor: list[0].flavor,
    }))
    .sort((a, b) => a.package.localeCompare(b.package) || compareVersions(a.from, b.from, a.flavor))
    .map(({ flavor, ...entry }) => entry)
}

/**
 * The Java projects known to publish all their libraries together, by groupId. A groupId alone does
 * not say so: org.apache.commons, org.webjars or org.bouncycastle hold libraries with versions of
 * their own, and one target for two of them can be a version that one never had (commons-text has
 * no 1.26.0). A project not listed here only keeps one change per library.
 *
 * To add one, check on Maven Central that a fixed version of any of its libraries is a release of
 * the others as well.
 */
const JAVA_RELEASED_TOGETHER = new Set([
  "ch.qos.logback",
  "com.fasterxml.jackson.core",
  "com.fasterxml.jackson.dataformat",
  "com.google.protobuf",
  "io.micrometer",
  "io.micronaut",
  "io.netty",
  "io.projectreactor.netty",
  "io.undertow",
  "io.vertx",
  "org.apache.cxf",
  "org.apache.logging.log4j",
  "org.apache.pdfbox",
  "org.apache.poi",
  "org.apache.shiro",
  "org.apache.sshd",
  "org.apache.struts",
  "org.apache.tika",
  "org.apache.tomcat",
  "org.apache.tomcat.embed",
  "org.apache.wicket",
  "org.codehaus.groovy",
  "org.eclipse.jetty",
  "org.eclipse.jetty.http2",
  "org.infinispan",
  "org.springframework",
  "org.springframework.ai",
  "org.springframework.boot",
  "org.springframework.integration",
  "org.springframework.security",
  "org.springframework.ws",
  "org.thymeleaf",
  "tools.jackson.core",
])

/**
 * The release a Java library came out with: its groupId and version, when its project publishes its
 * libraries together (Tomcat's tomcat-catalina and tomcat-coyote, Spring's spring-web and
 * spring-core), so that those of one version are updated together as well. null for the rest.
 */
function javaRelease(p: { ecosystem: string; packageName: string; packageVersion: string }): { groupId: string; key: string } | null {
  const colon = p.packageName.indexOf(":")
  if (p.ecosystem !== "Maven" || colon <= 0) return null
  const groupId = p.packageName.slice(0, colon)
  if (!JAVA_RELEASED_TOGETHER.has(groupId)) return null
  return { groupId, key: `${groupId}\u0000${p.packageVersion}` }
}

/** The major version, past an epoch or a "v"; null when the version does not start with a number. */
export function majorOf(v: string): string | null {
  return v.replace(/^\d+:/, "").match(/^v?(\d+)/)?.[1] ?? null
}

/**
 * The versions a Java release goes to. Usually one, the highest any of its packages needs. A
 * package with a fix only in another major version is listed on its own, or the whole release
 * would seem to need that step (Spring 5.3: all fixed in 5.3.x but one finding, fixed in 6.0).
 */
function releaseTargets(groupId: string, candidates: FixCandidate[]): RemediationAction["upgradeTo"] {
  const perPackage = upgradeTargets("via_direct", candidates)
  const ordered = [...perPackage].sort((a, b) => compareVersions(a.version, b.version, "generic"))
  // Every package is at the same version. Its own major version when a fix is in it, or the next one up.
  const from = ordered[0].from
  const main = majorOf((ordered.find((t) => majorOf(t.version) === majorOf(from)) ?? ordered[0]).version)
  return [
    { package: groupId, from, version: ordered.findLast((t) => majorOf(t.version) === main)!.version },
    ...perPackage.filter((t) => majorOf(t.version) !== main),
  ]
}

/**
 * The targets of a Java release whose packages do not all stay on one major version, taken apart:
 * the release's version and the packages that go elsewhere, by artifact name. null for other targets.
 */
export function splitReleaseTargets(targets: RemediationAction["upgradeTo"]): { version: string; others: { name: string; version: string }[] } | null {
  const [release, ...others] = targets
  if (others.length === 0) return null
  const inRelease = `${release.package}:`
  if (!others.every((t) => t.package.startsWith(inRelease))) return null
  return { version: release.version, others: others.map((t) => ({ name: t.package.slice(inRelease.length), version: t.version })) }
}

/** The target that applies to one package of a group. */
export function targetFor(
  group: Pick<RemediationAction, "kind" | "upgradeTo">,
  p: { packageName: string; packageVersion: string },
): RemediationAction["upgradeTo"][number] | undefined {
  const same = group.upgradeTo.filter((u) => u.from === p.packageVersion)
  return same.find((u) => u.package === p.packageName) ?? (group.kind === "via_direct" ? undefined : same[0])
}

export function buildRemediationPlan(
  alerts: RemediationAlertInput[],
  packages: RemediationPackageInput[],
  rebuild: Rebuild | null = null,
): RemediationPlan {
  const purlOf = (p: { name: string; version: string; ecosystem: string }) => buildPURL(p.name, p.version, p.ecosystem)
  const byPurl = new Map(packages.map((p) => [purlOf(p), p]))
  const parents = new Map<string, string[]>()
  for (const p of packages) {
    for (const dep of p.deps) {
      const list = parents.get(dep)
      if (list) list.push(purlOf(p))
      else parents.set(dep, [purlOf(p)])
    }
  }
  // heretix-api may report a finding under a different ecosystem than the
  // Package row's (see lib/scan.ts), so packages are found by name + version.
  const packageByNameVersion = new Map(packages.map((p) => [`${p.name}\u0000${p.version}`, p]))

  const actions = new Map<string, Omit<RemediationAction, "upgradeTo"> & { candidates: FixCandidate[]; packageSet: Set<string>; release?: string }>()
  const noFix = new Map<string, NoFixGroup>()

  const action = (kind: RemediationKind, target: string, roots: string[] = [], key = `${kind}\u0000${target}`) => {
    let group = actions.get(key)
    if (!group) {
      group = { ...newStats(), key, kind, target, roots, packages: [], candidates: [], packageSet: new Set() }
      actions.set(key, group)
    }
    return group
  }

  // The findings to group by Java release once all are known: one package alone keeps its own name.
  const java: { alert: RemediationAlertInput; release: { groupId: string; key: string } }[] = []
  const add = (group: ReturnType<typeof action>, alert: RemediationAlertInput) => {
    addToStats(group, alert)
    group.candidates.push({
      package: alert.packageName,
      from: alert.packageVersion,
      version: alert.fixedVersion!,
      flavor: group.kind === "os_update" ? versionFlavor(alert.ecosystem) : "generic",
    })
    group.packageSet.add(alert.packageName)
  }

  for (const alert of alerts) {
    if (!alert.fixedVersion) {
      const key = alert.fixStatus ?? ""
      let group = noFix.get(key)
      if (!group) {
        group = { ...newStats(), key, fixStatus: alert.fixStatus, distroPriorities: {}, notDependedOn: 0, notInUse: 0 }
        noFix.set(key, group)
      }
      addToStats(group, alert)
      const priority = alert.distroPriority ?? ""
      group.distroPriorities[priority] = (group.distroPriorities[priority] ?? 0) + 1
      // direct on an OS package means nothing installed depends on it (heretix-cli
      // reads it off the dependency graph); on a language package it means
      // declared by the project, which says nothing about removing it.
      const pkg = packageByNameVersion.get(`${alert.packageName}\u0000${alert.packageVersion}`)
      if (pkg?.direct === true && isOsEcosystem(alert.ecosystem)) group.notDependedOn++
      if (pkg?.inUse === false) group.notInUse++
      continue
    }

    let group: ReturnType<typeof action>
    if (rebuild?.clears(alert)) {
      group = action("image_rebuild", rebuild.base, [], "image_rebuild")
      addToStats(group, alert)
      group.packageSet.add(alert.packageName)
      continue
    }
    const pkg = packageByNameVersion.get(`${alert.packageName}\u0000${alert.packageVersion}`)
    // Checked first: an appliance's findings come back with an empty or
    // "advisory" ecosystem, which would otherwise read as an OS package. A
    // vendor product a scanner reported for the advisory search (heretix-cli's
    // Windows Server release), or a runtime it found outside any package manager
    // (ecosystem "product": Node.js or Python built from source), is updated as a
    // product too.
    if (pkg?.source === "manual" || alert.ecosystem === "advisory" || alert.ecosystem === "product") {
      group = action("product_update", alert.packageName)
    } else if (isOsEcosystem(alert.ecosystem)) {
      group = action("os_update", alert.sourcePackage ?? alert.packageName)
    } else {
      const roots = pkg && pkg.direct !== true ? directRoots(purlOf(pkg), byPurl, parents) : []
      if (pkg?.direct === true) {
        group = action("direct_upgrade", alert.packageName)
      } else if (roots.length > 0) {
        group = action("via_direct", roots.join(" / "), roots)
      } else if (alert.ecosystem === "Go" && alert.packageName === "stdlib") {
        group = action("go_rebuild", "stdlib")
      } else {
        const release = javaRelease(alert)
        if (release) {
          java.push({ alert, release })
          continue
        }
        group = action("package_update", alert.packageName)
      }
    }
    add(group, alert)
  }

  const packagesOf = new Map<string, Set<string>>()
  for (const { alert, release } of java) {
    const names = packagesOf.get(release.key)
    if (names) names.add(alert.packageName)
    else packagesOf.set(release.key, new Set([alert.packageName]))
  }
  for (const { alert, release } of java) {
    const count = packagesOf.get(release.key)!.size
    if (count === 1) {
      add(action("package_update", alert.packageName), alert)
      continue
    }
    const group = action("package_update", `${release.groupId} ${alert.packageVersion} (${count} packages)`, [], `package_update\u0000${release.key}`)
    group.release = release.groupId
    add(group, alert)
  }

  return {
    actions: [...actions.values()]
      .map(({ candidates, packageSet, release, ...group }) => ({
        ...group,
        upgradeTo: release ? releaseTargets(release, candidates) : upgradeTargets(group.kind, candidates),
        packages: [...packageSet].sort(),
      }))
      .sort(byUrgency),
    noFix: [...noFix.values()].sort(byUrgency),
  }
}

/**
 * A remediation plan as a work procedure: the Remediation tab's groups (lib/remediation.ts)
 * turned into what someone carries out, for an asset as a whole or for one group.
 *
 * Everything here is taken from the data, by code: the packages and versions from the asset's
 * inventory and alerts, the workarounds verbatim from the advisories, and the restarts from what
 * heretix-cli saw running. Nothing is written by a model. What can be checked mechanically is
 * checked, and the results go with the plan (see Check), so the person who approves it knows what
 * was verified and what is left to them.
 *
 * Package names and versions come from an imported SBOM, which anyone with an import token can
 * write, so a name that is not a plain package name is never put into a command (SAFE_TOKEN); the
 * item says so instead.
 */
import { fixStatusLabel } from "@/lib/fix-status"
import { compareAlertUrgency, isOsEcosystem, majorOf, targetFor, type RemediationAction, type RemediationPlan } from "@/lib/remediation"
import { getAlertSeverityTier, type SeverityTier } from "@/lib/severity"
import { compareVersions, versionFlavor, type VersionFlavor } from "@/lib/version-compare"
import type { MicrosoftUpdate } from "@/lib/microsoft-updates"
import type { Workaround } from "@/lib/workarounds"

export type PlanAsset = {
  name: string
  hostname: string
  /** "host" or "docker_image". */
  assetType: string
  osName: string
  scannedAt: Date | null
  /** When the packages were collected; scannedAt is the last scan. */
  inventoryAt: Date | null
  sbomTool: string | null
}

export type PlanAlert = {
  id: string
  distroPriority: string | null
  externalId: string
  packageName: string
  packageVersion: string
  ecosystem: string
  sourcePackage: string | null
  fixedVersion: string | null
  fixStatus: string | null
  severity: string | null
  cvssScore: number | null
  isKev: boolean
  summary: string | null
  approximateMatch: boolean
}

export type PlanPackage = {
  name: string
  version: string
  ecosystem: string
  source: string
  sourcePackage: string | null
  sourceVersion: string | null
  direct: boolean | null
  inUse: boolean | null
  usedBy: string[]
}

/** The workarounds read for a group's alerts (lib/remediation-plan-data.ts reads at most a few per group). */
export type GroupWorkarounds = {
  byAlert: Map<string, Workaround[]>
  /** Alerts of the group whose advisories were not read, past the limit. */
  omitted: number
  /** Alerts whose advisories could not be read (heretix-api unreachable, ...). */
  failed: number
}

export type CheckLevel = "ok" | "warning" | "attention"
export type Check = { level: CheckLevel; text: string }

export type PlanAlertLine = {
  externalId: string
  package: string
  version: string
  fixedVersion: string | null
  severity: SeverityTier
  cvssScore: number | null
  isKev: boolean
  summary: string | null
}

export type PackageManager = "apt" | "dnf" | "apk"

type ItemBase = {
  /** The Remediation tab's group key, and which list it is in. */
  key: string
  section: "actions" | "noFix"
  title: string
  alerts: PlanAlertLine[]
  checks: Check[]
}

export type OsUpdateItem = ItemBase & {
  kind: "os_update"
  image: boolean
  manager: PackageManager | null
  sourcePackage: string
  /** The installed binary packages built from the source package, which are updated together. */
  binaries: { name: string; version: string }[]
  /** Binaries left out of the commands because their names are not plain package names. */
  unsafeBinaries: string[]
  upgradeTo: RemediationAction["upgradeTo"]
  /** The source version each binary must reach, for a dpkg check after the update (Debian, Ubuntu). */
  debSourceFix: string | null
  /**
   * The version each package with a finding must reach, for an rpm or apk check after the update.
   * Per package, not one for the source as on Debian: binaries of one source can carry versions of
   * their own (nspr 4.39.0 is built from nss 3.124.0). Empty for a kernel.
   */
  packageFixes: { name: string; version: string }[]
  /** Packages with a finding whose fixed version is not one rpm or apk can be asked to compare. */
  uncheckedPackages: string[]
  restart: { known: boolean; services: string[] }
  /** A kernel is updated: the fix runs only after a reboot. */
  reboot: boolean
  /**
   * The packages the commands name. Usually the binaries; for a Debian or Ubuntu kernel, the
   * kernel metapackages installed (linux-image-amd64, linux-generic), since a fixed kernel comes
   * as a new package under a new ABI name (linux-image-6.1.0-22-amd64) that updating the old one
   * never installs. Empty when there is nothing safe to name.
   */
  updatePackages: string[]
}

/** An image's findings that are gone once it is built again on the newest build of its base. */
export type RebuildItem = ItemBase & {
  kind: "image_rebuild"
  base: string
  /** When that build was made, when the image says. */
  built: string | null
  /** When it was looked up: when the image was collected. */
  checkedAt: Date | null
}

export type DependencyItem = ItemBase & {
  kind: "direct_upgrade" | "via_direct" | "package_update" | "go_rebuild"
  ecosystem: string
  roots: string[]
  upgradeTo: RemediationAction["upgradeTo"]
  /** The vulnerable packages inside: a Java release names only its groupId in the title and target. */
  packages: string[]
}

export type ProductItem = ItemBase & {
  kind: "product_update"
  product: string
  upgradeTo: RemediationAction["upgradeTo"]
  /** The KBs that bring a Microsoft product to its targets, one entry per target (lib/microsoft-updates.ts). */
  updates: MicrosoftUpdate[]
  /** Registered by hand, so its version is edited by hand after the update; false when the SBOM reports it. */
  manual: boolean
  workarounds: WorkaroundGroup[]
}

export type NoFixItem = ItemBase & {
  kind: "no_fix"
  fixStatus: string | null
  workarounds: WorkaroundGroup[]
  /** OS packages nothing installed depends on, and packages no running process had loaded. Facts, not advice. */
  notDependedOn: string[]
  notInUse: string[]
}

/**
 * One workaround text and the findings it is given for. A vendor writes the same text for many
 * CVEs, above all "no mitigation is available" (more than half of Red Hat VEX's), and listing it
 * once per finding buried the few that say what to do: each text is written once, with its
 * findings, the ones for the fewest findings (the specific ones) first.
 */
export type WorkaroundGroup = { text: string; sources: string[]; findings: string[] }

export type PlanItem = RebuildItem | OsUpdateItem | DependencyItem | ProductItem | NoFixItem

export type PlanDocument = {
  asset: PlanAsset
  generatedAt: Date
  items: PlanItem[]
  /** Checks over the whole plan: that every open alert is in it, once. */
  checks: Check[]
  /** Open alerts the plan covers. */
  alertCount: number
}

// A package name or version that can go into a shell command as it is: what dpkg, rpm and apk
// allow, and nothing a shell reads specially. No hyphen at the end: "apt-get install name-" removes
// the package. heretix-cli has the same rule (remediate/host.go).
const SAFE_TOKEN = /^[A-Za-z0-9]([A-Za-z0-9.+_:~-]*[A-Za-z0-9.+_:~])?$/

export function isSafeToken(s: string): boolean {
  return SAFE_TOKEN.test(s)
}

export function packageManagerOf(ecosystem: string): PackageManager | null {
  if (ecosystem.startsWith("Debian:") || ecosystem.startsWith("Ubuntu:")) return "apt"
  if (ecosystem.startsWith("Alpine:")) return "apk"
  if (/^(Red Hat|AlmaLinux|Rocky Linux|Rocky|Oracle Linux|CentOS):/.test(ecosystem) || ecosystem === "oracle-linux") return "dnf"
  return null
}

// Updating these takes a reboot to take effect.
const KERNEL = /^(kernel(-core|-modules.*|-uek.*)?|linux-image-.+|linux-modules-.+|linux-(lts|virt|edge|rpi.*))$/
// Debian and Ubuntu kernel metapackages: no ABI number in the name, and they pull the newest kernel.
const APT_KERNEL_META = /^linux-(image-|headers-)?(amd64|arm64|armmp|686|686-pae|rt-amd64|rt-arm64|cloud-amd64|cloud-arm64|generic|generic-hwe-[\d.]+|virtual|lowlatency|aws|azure|gcp|oracle|kvm|raspi)$/
/**
 * What had a package loaded, split into what a restart names (systemd units: "ssh.service",
 * "user@1000.service") and the rest (a shell, sudo, systemd itself), which no service restart
 * reaches: those end and start again, as a login does, or with a reboot.
 */
export function splitRestart(names: string[]): { units: string[]; processes: string[] } {
  const isUnit = (n: string) => /\.(service|socket|timer|path|mount|scope|slice)$/.test(n)
  return { units: names.filter(isUnit), processes: names.filter((n) => !isUnit(n)) }
}

/** The restart advice in words, shared by the plan's checks and its Markdown steps. */
export function restartText(services: string[]): string {
  const { units, processes } = splitRestart(services)
  const parts: string[] = []
  if (units.length > 0) parts.push(`Restart these services after the update: ${units.join(", ")}.`)
  if (processes.length > 0) parts.push(`Also loaded by processes outside a service, which a restart of a service does not reach (log out and in, end and start them again, or reboot): ${processes.join(", ")}.`)
  return parts.join(" ")
}

// Loaded by nearly every process: restart everything that runs, or reboot.
const WIDE = /^(glibc|glibc-common|libc6|libc-bin|musl|systemd|libsystemd0|openssl-libs|libssl\d.*|dbus.*)$/

const TITLES: Record<PlanItem["kind"], (target: string) => string> = {
  image_rebuild: (t) => `Rebuild the image on the newest ${t}`,
  os_update: (t) => `Update ${t}`,
  direct_upgrade: (t) => `Upgrade ${t}`,
  via_direct: (t) => `Upgrade ${t} (brings in the vulnerable packages)`,
  package_update: (t) => `Update ${t}`,
  go_rebuild: () => "Rebuild with a newer Go",
  product_update: (t) => `Update ${t}`,
  no_fix: (t) => t,
}

function alertLine(a: PlanAlert): PlanAlertLine {
  return {
    externalId: a.externalId,
    package: a.packageName,
    version: a.packageVersion,
    fixedVersion: a.fixedVersion,
    severity: getAlertSeverityTier(a.severity, a.cvssScore),
    cvssScore: a.cvssScore,
    isKev: a.isKev,
    summary: a.summary,
  }
}

/** Checks every group of changes gets: the target covers every fix, the line it stays on, and versions that could not be compared. */
function upgradeChecks(group: RemediationAction, alerts: PlanAlert[], flavor: VersionFlavor): Check[] {
  const checks: Check[] = []
  const short = alerts.filter((a) => {
    const up = targetFor(group, a)
    return !up || !a.fixedVersion || compareVersions(up.version, a.fixedVersion, flavor) < 0
  })
  checks.push(short.length === 0
    ? { level: "ok", text: "The target version is at or above the fixed version of every finding in this group." }
    : { level: "attention", text: `The target version is below the fixed version of ${short.length} finding(s): ${short.map((a) => a.externalId).join(", ")}.` })

  for (const u of group.upgradeTo) {
    const from = majorOf(u.from)
    const to = majorOf(u.version)
    if (from && to && from !== to) {
      checks.push({ level: "warning", text: `${u.package} goes from major version ${from} to ${to} (${u.from} to ${u.version}): check the release notes for breaking changes.` })
    }
  }
  const approximate = alerts.filter((a) => a.approximateMatch)
  if (approximate.length > 0) {
    checks.push({ level: "warning", text: `${approximate.length} finding(s) were matched without a version comparison (the version could not be compared): ${approximate.map((a) => a.externalId).join(", ")}. Confirm they apply.` })
  }
  return checks
}

// The whole version of a package, release included, which the check after the update takes apart.
const FULL_VERSION = { dnf: /^(\d+:)?[^:-]+-[^:-]+$/, apk: /^[^:-]+-r\d+$/ }

/** The highest fixed version of each package's findings, and the packages it cannot be checked for. */
function packageFixVersions(alerts: PlanAlert[], manager: "dnf" | "apk"): Pick<OsUpdateItem, "packageFixes" | "uncheckedPackages"> {
  const fixes = new Map<string, string>()
  const unchecked = new Set<string>()
  for (const a of alerts) {
    if (!isSafeToken(a.packageName)) continue
    if (!a.fixedVersion || !isSafeToken(a.fixedVersion) || !FULL_VERSION[manager].test(a.fixedVersion)) {
      unchecked.add(a.packageName)
      continue
    }
    const known = fixes.get(a.packageName)
    if (!known || compareVersions(a.fixedVersion, known, versionFlavor(a.ecosystem)) > 0) fixes.set(a.packageName, a.fixedVersion)
  }
  return {
    packageFixes: [...fixes].map(([name, version]) => ({ name, version })).sort((a, b) => a.name.localeCompare(b.name)),
    uncheckedPackages: [...unchecked].sort(),
  }
}

function osUpdateItem(group: RemediationAction, alerts: PlanAlert[], packages: PlanPackage[], asset: PlanAsset): OsUpdateItem {
  const ecosystem = alerts[0]?.ecosystem ?? ""
  const manager = packageManagerOf(ecosystem)
  const flavor = versionFlavor(ecosystem)
  const installed = packages.filter((p) => isOsEcosystem(p.ecosystem) && (p.sourcePackage ?? p.name) === group.target)
  // An alert's own package always belongs, even when the inventory lost the link to its source.
  for (const a of alerts) {
    if (!installed.some((p) => p.name === a.packageName)) {
      installed.push({ name: a.packageName, version: a.packageVersion, ecosystem: a.ecosystem, source: "", sourcePackage: a.sourcePackage, sourceVersion: null, direct: null, inUse: null, usedBy: [] })
    }
  }
  const unique = [...new Map(installed.map((p) => [p.name, p])).values()].sort((a, b) => a.name.localeCompare(b.name))
  const binaries = unique.filter((p) => isSafeToken(p.name)).map((p) => ({ name: p.name, version: p.version }))
  const unsafeBinaries = unique.filter((p) => !isSafeToken(p.name)).map((p) => p.name)

  const known = unique.some((p) => p.inUse !== null)
  const services = [...new Set(unique.flatMap((p) => p.usedBy))].sort()
  const reboot = unique.some((p) => KERNEL.test(p.name))
  const wide = unique.filter((p) => WIDE.test(p.name)).map((p) => p.name)

  const checks = upgradeChecks(group, alerts, flavor)
  const image = asset.assetType === "docker_image"
  if (!manager) checks.push({ level: "attention", text: `No package manager is known for the ecosystem "${ecosystem}": the commands are left out.` })
  if (unsafeBinaries.length > 0) checks.push({ level: "attention", text: `Left out of the commands, as their names are not plain package names: ${unsafeBinaries.join(", ")}. Update them by hand.` })

  // A Debian or Ubuntu kernel is fixed by a new package, which the metapackage brings in.
  const aptKernel = manager === "apt" && reboot
  const kernelMeta = aptKernel
    ? [...new Set(packages.filter((p) => isOsEcosystem(p.ecosystem) && APT_KERNEL_META.test(p.name) && isSafeToken(p.name)).map((p) => p.name))].sort()
    : []
  const updatePackages = aptKernel ? kernelMeta : binaries.map((b) => b.name)
  if (aptKernel) {
    checks.push(kernelMeta.length > 0
      ? { level: "ok", text: `The fixed kernel comes as a new package under a new name: the commands update the kernel metapackage (${kernelMeta.join(", ")}), which installs it.` }
      : { level: "attention", text: "The fixed kernel comes as a new package under a new name, and no kernel metapackage (linux-image-amd64, linux-generic, ...) is installed to bring it in: install the newest kernel package by hand. The commands are left out." })
  }
  if (!image) {
    if (reboot) {
      checks.push({ level: "attention", text: "A kernel package is updated: the fix takes effect only after a reboot." })
      checks.push({ level: "warning", text: `The old kernel stays installed after the reboot, and a scan still reports it until it is removed (${manager === "apt" ? "apt-get autoremove --purge" : manager === "dnf" ? "dnf remove --oldinstallonly" : "your package manager"}).` })
    } else {
      if (wide.length > 0) checks.push({ level: "warning", text: `${wide.join(", ")} is loaded by most processes: restart every service that runs, or reboot.` })
      checks.push(known
        ? { level: "ok", text: services.length > 0 ? `These packages were loaded at the scan. ${restartText(services)}` : "No running process had these packages loaded at the scan: no restart is known to be needed." }
        : { level: "warning", text: "The SBOM does not say which processes use these packages (it was not collected as root on the running host): find the services to restart with needs-restarting (dnf) or needrestart (apt)." })
    }
  }

  // Debian's fixed version is the source package's; its binaries can carry another version
  // (an epoch, a binNMU "+b1"), so the check after the update compares the source version. Not
  // for a kernel: the old package keeps its old version, and the new one runs only after a reboot.
  const debSourceFix = manager === "apt" && !reboot && group.upgradeTo.length > 0 && group.upgradeTo.every((u) => isSafeToken(u.version))
    ? group.upgradeTo.map((u) => u.version).reduce((a, b) => (compareVersions(a, b, "deb") >= 0 ? a : b))
    : null
  const { packageFixes, uncheckedPackages } = manager && manager !== "apt" && !reboot
    ? packageFixVersions(alerts, manager)
    : { packageFixes: [], uncheckedPackages: [] }

  return {
    kind: "os_update", key: group.key, section: "actions", title: TITLES.os_update(group.target),
    alerts: alerts.map(alertLine), checks, image, manager, sourcePackage: group.target,
    binaries, unsafeBinaries, upgradeTo: group.upgradeTo, debSourceFix, packageFixes, uncheckedPackages, restart: { known, services }, reboot, updatePackages,
  }
}

function dependencyItem(group: RemediationAction, alerts: PlanAlert[]): DependencyItem {
  const kind = group.kind as DependencyItem["kind"]
  const ecosystem = alerts[0]?.ecosystem ?? ""
  return {
    kind, key: group.key, section: "actions", title: TITLES[kind](group.target),
    alerts: alerts.map(alertLine), checks: upgradeChecks(group, alerts, "generic"),
    ecosystem, roots: group.roots, upgradeTo: group.upgradeTo, packages: group.packages,
  }
}

/** The group's workarounds by text, each with its findings and sources; the specific ones first. */
function groupWorkarounds(alerts: PlanAlert[], found: GroupWorkarounds | undefined): WorkaroundGroup[] {
  if (!found) return []
  const byText = new Map<string, WorkaroundGroup>()
  for (const a of alerts) {
    for (const w of found.byAlert.get(a.id) ?? []) {
      let g = byText.get(w.text)
      if (!g) byText.set(w.text, (g = { text: w.text, sources: [], findings: [] }))
      for (const s of w.sources) if (!g.sources.includes(s)) g.sources.push(s)
      if (!g.findings.includes(a.externalId)) g.findings.push(a.externalId)
    }
  }
  // Stable: among texts for as many findings, the order of the most urgent finding.
  return [...byText.values()].sort((x, y) => x.findings.length - y.findings.length)
}

function workaroundChecks(alerts: PlanAlert[], found: GroupWorkarounds | undefined): Check[] {
  const checks: Check[] = []
  if (!found) return checks
  const without = alerts.filter((a) => found.byAlert.get(a.id)?.length === 0).length
  if (without > 0) checks.push({ level: "warning", text: `${without} finding(s) have no published workaround.` })
  if (found.omitted > 0) checks.push({ level: "warning", text: `The advisories of ${found.omitted} more finding(s) were not read here: see each alert in heretix-management.` })
  if (found.failed > 0) checks.push({ level: "attention", text: `The advisories of ${found.failed} finding(s) could not be read from heretix-api: their workarounds are missing here.` })
  return checks
}

function productItem(group: RemediationAction, alerts: PlanAlert[], packages: PlanPackage[], found: GroupWorkarounds | undefined, allUpdates: MicrosoftUpdate[]): ProductItem {
  const updates = allUpdates.filter((u) => group.upgradeTo.some((t) => t.package === u.product && t.version === u.version))
  const unread: Check[] = updates.some((u) => u.failed && u.kbs.length === 0)
    ? [{ level: "attention", text: "The update's KB number could not be read from heretix-api: look it up by the target build." }]
    : []
  return {
    kind: "product_update", key: group.key, section: "actions", title: TITLES.product_update(group.target),
    alerts: alerts.map(alertLine),
    checks: [...upgradeChecks(group, alerts, "generic"), ...unread, ...workaroundChecks(alerts, found)],
    product: group.target, upgradeTo: group.upgradeTo, updates,
    manual: packages.some((p) => p.name === group.target && p.source === "manual"),
    workarounds: groupWorkarounds(alerts, found),
  }
}

function noFixItem(key: string, fixStatus: string | null, alerts: PlanAlert[], packages: PlanPackage[], found: GroupWorkarounds | undefined): NoFixItem {
  const pkgOf = (a: PlanAlert) => packages.find((p) => p.name === a.packageName && p.version === a.packageVersion)
  const names = (keep: (p: PlanPackage, a: PlanAlert) => boolean) =>
    [...new Set(alerts.flatMap((a) => { const p = pkgOf(a); return p && keep(p, a) ? [p.name] : [] }))].sort()
  const label = fixStatusLabel(fixStatus) ?? "No fix status given"
  return {
    kind: "no_fix", key, section: "noFix", title: `No fix available: ${label}`,
    alerts: alerts.map(alertLine), checks: workaroundChecks(alerts, found),
    fixStatus, workarounds: groupWorkarounds(alerts, found),
    notDependedOn: names((p, a) => p.direct === true && isOsEcosystem(a.ecosystem)),
    notInUse: names((p) => p.inUse === false),
  }
}

export type BuildPlanInput = {
  asset: PlanAsset
  newestBase?: { built: string | null } | null
  plan: RemediationPlan
  alerts: PlanAlert[]
  packages: PlanPackage[]
  /** By group key; only the groups whose advisories were read. */
  workarounds: Map<string, GroupWorkarounds>
  microsoftUpdates?: MicrosoftUpdate[]
  generatedAt: Date
}

/** The plan as a document, most urgent group first, as on the Remediation tab. */
export function buildPlanDocument(input: BuildPlanInput): PlanDocument {
  const { asset, newestBase, plan, alerts, packages, workarounds, microsoftUpdates = [], generatedAt } = input
  const byId = new Map(alerts.map((a) => [a.id, a]))
  const groupAlerts = (ids: string[]) => ids.map((id) => byId.get(id)).filter((a): a is PlanAlert => !!a).sort(compareAlertUrgency)

  const items: PlanItem[] = []
  for (const group of plan.actions) {
    const list = groupAlerts(group.alertIds)
    if (group.kind === "image_rebuild") {
      items.push({
        kind: "image_rebuild", key: group.key, section: "actions", title: TITLES.image_rebuild(group.target), alerts: list.map(alertLine), checks: [],
        base: group.target, built: newestBase?.built ?? null, checkedAt: asset.inventoryAt,
      })
    } else if (group.kind === "os_update") items.push(osUpdateItem(group, list, packages, asset))
    else if (group.kind === "product_update") items.push(productItem(group, list, packages, workarounds.get(group.key), microsoftUpdates))
    else items.push(dependencyItem(group, list))
  }
  for (const group of plan.noFix) {
    items.push(noFixItem(group.key, group.fixStatus, groupAlerts(group.alertIds), packages, workarounds.get(group.key)))
  }

  // Every alert the plan was built from is in exactly one item: nothing dropped, nothing twice.
  const covered = new Map<string, number>()
  for (const group of [...plan.actions, ...plan.noFix]) {
    for (const id of group.alertIds) covered.set(id, (covered.get(id) ?? 0) + 1)
  }
  const expected = alerts.length
  const twice = [...covered.values()].filter((n) => n > 1).length
  const missing = alerts.filter((a) => !covered.has(a.id)).length
  const checks: Check[] = missing === 0 && twice === 0
    ? [{ level: "ok", text: `All ${expected} open finding(s) are in exactly one step of this plan.` }]
    : [{ level: "attention", text: `${missing} open finding(s) are in no step and ${twice} in more than one: the plan is incomplete, do not rely on it.` }]

  return { asset, generatedAt, items, checks, alertCount: expected }
}

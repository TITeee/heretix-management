/**
 * An asset's remediation plan as data, for heretix-cli remediate: the OS updates of a host, with
 * what each one is made of, and no command at all. The cli builds its own commands from the
 * package manager it finds on the host, so a plan that someone tampered with can at worst ask for
 * an upgrade of a package already installed (the cli checks the names, the manager and that the
 * package is installed and older than the fix).
 *
 * Only the steps a host can take are listed (OS package updates with a package manager and
 * packages to name); the rest of the plan (dependencies, products, findings with no fix, an image)
 * is counted, not described: the Markdown plan is for those.
 */
import { splitRestart, type OsUpdateItem, type PlanAlertLine, type PlanDocument } from "@/lib/remediation-plan"

/** Bumped when the shape changes in a way a cli reading the old one would misread. */
export const PLAN_DATA_SCHEMA = 1

export type PlanStepData = {
  key: string
  sourcePackage: string
  manager: "apt" | "dnf" | "apk"
  /** The packages to upgrade: plain package names. */
  packages: string[]
  /** What is installed now, and what each source version must reach. */
  installed: { name: string; version: string }[]
  fix: {
    /** Debian and Ubuntu: the source version every binary must reach. */
    debSourceVersion: string | null
    targets: { from: string; version: string }[]
  }
  findings: { total: number; kev: number; maxSeverity: string }
  reboot: boolean
  restart: { known: boolean; services: string[]; processes: string[] }
  checks: { level: string; text: string }[]
  /** Binaries left out because their names are no plain package names. */
  leftOut: string[]
}

export type PlanData = {
  schema: number
  asset: { id: string; hostname: string; name: string; osName: string; assetType: string; scannedAt: string | null }
  generatedAt: string
  /** The open and in-progress findings of the asset, all of them in the plan, and how many are KEV. */
  alertCount: number
  kevCount: number
  steps: PlanStepData[]
  /** Plan items a host cannot take as an OS update, counted by kind. */
  /** Tells heretix-cli that the report of a run that applied nothing is taken too (lib/update-notes.ts). */
  takesChecks: true
  notApplied: { dependencies: number; products: number; noFix: number; osUpdatesWithoutPackages: number }
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "na"]

function maxSeverity(alerts: PlanAlertLine[]): string {
  let best = SEVERITY_ORDER.length - 1
  for (const a of alerts) best = Math.min(best, Math.max(0, SEVERITY_ORDER.indexOf(a.severity)))
  return alerts.length === 0 ? "na" : SEVERITY_ORDER[best]
}

function stepOf(item: OsUpdateItem): PlanStepData | null {
  if (item.image || !item.manager || item.updatePackages.length === 0) return null
  const { units, processes } = splitRestart(item.restart.services)
  return {
    key: item.key,
    sourcePackage: item.sourcePackage,
    manager: item.manager,
    packages: item.updatePackages,
    installed: item.binaries,
    fix: { debSourceVersion: item.debSourceFix, targets: item.upgradeTo.map((u) => ({ from: u.from, version: u.version })) },
    findings: { total: item.alerts.length, kev: item.alerts.filter((a) => a.isKev).length, maxSeverity: maxSeverity(item.alerts) },
    reboot: item.reboot,
    restart: { known: item.restart.known, services: units, processes },
    checks: item.checks.map((c) => ({ level: c.level, text: c.text })),
    leftOut: item.unsafeBinaries,
  }
}

/** The plan as data. KEV steps first, then by the worst severity, as the Remediation tab orders them. */
export function planData(doc: PlanDocument, assetId: string): PlanData {
  const steps: PlanStepData[] = []
  const notApplied = { dependencies: 0, products: 0, noFix: 0, osUpdatesWithoutPackages: 0 }
  for (const item of doc.items) {
    if (item.kind === "os_update") {
      const step = stepOf(item)
      if (step) steps.push(step)
      else notApplied.osUpdatesWithoutPackages++
    } else if (item.kind === "image_rebuild") notApplied.osUpdatesWithoutPackages++
    else if (item.kind === "product_update") notApplied.products++
    else if (item.kind === "no_fix") notApplied.noFix++
    else notApplied.dependencies++
  }
  const rank = (s: PlanStepData) => [s.findings.kev > 0 ? 0 : 1, SEVERITY_ORDER.indexOf(s.findings.maxSeverity)] as const
  steps.sort((a, b) => rank(a)[0] - rank(b)[0] || rank(a)[1] - rank(b)[1] || b.findings.total - a.findings.total)
  return {
    schema: PLAN_DATA_SCHEMA,
    asset: {
      id: assetId,
      hostname: doc.asset.hostname,
      name: doc.asset.name,
      osName: doc.asset.osName,
      assetType: doc.asset.assetType,
      scannedAt: doc.asset.scannedAt ? doc.asset.scannedAt.toISOString() : null,
    },
    generatedAt: doc.generatedAt.toISOString(),
    alertCount: doc.alertCount,
    kevCount: doc.items.reduce((n, item) => n + item.alerts.filter((a) => a.isKev).length, 0),
    steps,
    takesChecks: true,
    notApplied,
  }
}

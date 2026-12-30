import { compareVersions, versionFlavor } from "@/lib/version-compare"
import { isLinuxHost, type HostKind } from "@/lib/host-schedule"

/**
 * What still runs old code on a host after its updates, as the Assets pages show it: from the
 * runtime facts of its last SBOM (Package.inUse, needsRestart, restartNeededBy). An alert is
 * resolved once the new version is installed, so nothing else on those pages says this.
 */
export type RestartState = {
  /**
   * Why nothing can be said, which is not "none needed"; null when something can. "facts": the SBOM
   * has no runtime facts. "stale": it says none is needed, but the host has stopped reporting. What
   * does need a restart is shown either way.
   */
  unknown: "facts" | "stale" | null
  /** A newer kernel is installed than the one that runs. */
  reboot: { running: string; installed: string } | null
  /** Systemd units, and processes outside one, that run a replaced file. Sorted. */
  services: string[]
  processes: string[]
  /** Something does, but the SBOM does not name it (heretix-cli before 0.7.1). */
  unnamed: boolean
}

export type RestartPackage = {
  name: string
  version: string
  ecosystem: string
  inUse: boolean | null
  needsRestart: boolean
  restartNeededBy: string[]
}

/**
 * The kernel line an image package belongs to, null for any other package. dpkg has the version
 * and the flavor in the name (linux-image-6.8.0-45-generic): the flavors are separate lines, and
 * a newer kernel of another one is not what this host boots next.
 */
function kernelLine(name: string): string | null {
  if (name === "kernel" || name === "kernel-core") return name
  const deb = /^linux-image-(?:unsigned-)?(\d.*)$/.exec(name)
  return deb ? `linux-image:${/-([a-z][a-z0-9-]*)$/.exec(deb[1])?.[1] ?? ""}` : null
}

function pendingReboot(packages: RestartPackage[]): RestartState["reboot"] {
  const kernels = packages.flatMap((p) => {
    const line = kernelLine(p.name)
    return line === null ? [] : [{ ...p, line }]
  })
  for (const running of kernels.filter((k) => k.inUse === true)) {
    const flavor = versionFlavor(running.ecosystem)
    const newest = kernels
      .filter((k) => k.line === running.line)
      .reduce((a, b) => (compareVersions(b.version, a.version, flavor) > 0 ? b : a))
    if (newest.inUse === false && compareVersions(newest.version, running.version, flavor) > 0) {
      return { running: running.version, installed: newest.version }
    }
  }
  return null
}

/** Null for an asset this does not apply to: an image, an appliance registered by hand, a Windows Server. */
export function restartState(host: HostKind, packages: RestartPackage[], { stopped = false, known = packages.some((p) => p.inUse !== null) } = {}): RestartState | null {
  if (!isLinuxHost(host)) return null
  const waiting = packages.filter((p) => p.needsRestart)
  const names = [...new Set(waiting.flatMap((p) => p.restartNeededBy))].sort()
  const reboot = pendingReboot(packages)
  const needed = waiting.length > 0 || reboot !== null
  return {
    unknown: needed ? null : !known ? "facts" : stopped ? "stale" : null,
    reboot,
    services: names.filter((n) => n.endsWith(".service")),
    processes: names.filter((n) => !n.endsWith(".service")),
    unnamed: waiting.some((p) => p.restartNeededBy.length === 0),
  }
}

export type RestartKind = "reboot" | "services" | "unknown"

export const RESTART_LABELS: Record<RestartKind, string> = {
  reboot: "Reboot",
  services: "Services",
  unknown: "Unknown",
}

/** What the filter matches and the order goes by; empty when nothing is needed or it does not apply. */
export function restartKinds(state: RestartState | null): RestartKind[] {
  if (!state) return []
  if (state.unknown) return ["unknown"]
  const kinds: RestartKind[] = []
  if (state.reboot) kinds.push("reboot")
  if (state.services.length + state.processes.length > 0 || state.unnamed) kinds.push("services")
  return kinds
}

/** For sorting: a reboot first, then the most services, then unknown, then nothing to do. */
export function restartRank(state: RestartState | null): number {
  if (!state) return 0
  if (state.unknown) return 1
  const waiting = state.services.length + state.processes.length + (state.unnamed ? 1 : 0)
  if (waiting === 0 && !state.reboot) return 0
  return 2 + waiting + (state.reboot ? 1_000_000 : 0)
}

/** "3 services", "1 process": processes are counted only when no service waits. */
export function waitingLabel(state: RestartState): string | null {
  const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`
  if (state.services.length > 0) return count(state.services.length, "service", "services")
  if (state.processes.length > 0) return count(state.processes.length, "process", "processes")
  return state.unnamed ? "Services" : null
}

const MAX_NAMES = 15

export function nameList(names: string[]): string {
  const shown = names.slice(0, MAX_NAMES).join(", ")
  return names.length > MAX_NAMES ? `${shown} and ${names.length - MAX_NAMES} more` : shown
}

export const RESTART_UNKNOWN_NOTES: Record<NonNullable<RestartState["unknown"]>, string> = {
  facts: "The last SBOM does not say what the running processes use. heretix-cli collects it when it runs on the host as root.",
  stale: "None was needed at the last report, but the host has stopped reporting.",
}

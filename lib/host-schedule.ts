/** What a host does by itself every night (heretix-cli schedule), as the Assets pages show it. */
export type ScheduleState = "report" | "kev" | "stopped" | "off" | "none"

export type HostKind = { assetType: string; osId: string; osName: string }

/** Where heretix-cli runs and reads the processes: not an image, an appliance registered by hand or a Windows Server. */
export function isLinuxHost(a: HostKind): boolean {
  return a.assetType === "host" && a.osId !== "manual" && !/windows/i.test(a.osName)
}

type Host = HostKind & { scheduledSeenAt: Date | null; scheduledApply: string | null }

/**
 * `silentBefore` is the time since when a host must have reported (lib/host-watch.ts), null when
 * none can be judged now. "none" is an asset that cannot have a schedule: an image, an appliance
 * registered by hand, a Windows Server. "off" is a host that could and has none.
 */
export function scheduleState(a: Host, silentBefore: Date | null): ScheduleState {
  if (a.scheduledSeenAt) {
    if (silentBefore && a.scheduledSeenAt < silentBefore) return "stopped"
    return a.scheduledApply === "kev" ? "kev" : "report"
  }
  return isLinuxHost(a) ? "off" : "none"
}

export const SCHEDULE_LABELS: Record<Exclude<ScheduleState, "none">, string> = {
  report: "On",
  kev: "On, KEV updates",
  stopped: "Stopped",
  off: "Off",
}

/** What the state means, for a tooltip and the asset page. */
export const SCHEDULE_NOTES: Record<Exclude<ScheduleState, "none">, string> = {
  report: "Reports its packages every night. Updates are not applied by itself.",
  kev: "Reports its packages every night and applies the updates that fix known exploited vulnerabilities.",
  stopped: "Set up to report every night, but nothing has come for two days. Run \"sudo heretix-cli schedule status\" on the host.",
  off: "Does not report by itself. Its packages are as of the last upload.",
}

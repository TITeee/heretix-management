import { describe, it, expect } from "vitest"
import { scheduleState } from "./host-schedule"

const cutoff = new Date("2026-12-28T10:00:00Z")
const host = { assetType: "host", osId: "", osName: "Debian 12", scheduledSeenAt: null as Date | null, scheduledApply: null as string | null }
const seen = new Date("2026-12-30T02:00:00Z")
const old = new Date("2026-12-28T02:00:00Z")

describe("scheduleState", () => {
  it.each([
    ["reports", { ...host, scheduledSeenAt: seen }, cutoff, "report"],
    ["applies updates too", { ...host, scheduledSeenAt: seen, scheduledApply: "kev" }, cutoff, "kev"],
    ["went silent", { ...host, scheduledSeenAt: old, scheduledApply: "kev" }, cutoff, "stopped"],
    ["cannot be judged yet", { ...host, scheduledSeenAt: old }, null, "report"],
    ["has none", host, cutoff, "off"],
    ["is an image", { ...host, assetType: "docker_image" }, cutoff, "none"],
    ["is an appliance", { ...host, osId: "manual", osName: "Manual Asset" }, cutoff, "none"],
    ["is a Windows Server", { ...host, osName: "Windows Server 2022" }, cutoff, "none"],
  ] as const)("%s", (_, asset, silentBefore, want) => {
    expect(scheduleState(asset, silentBefore)).toBe(want)
  })
})

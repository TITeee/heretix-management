import { describe, it, expect } from "vitest"
import { nameList, restartKinds, restartRank, restartState, waitingLabel, type RestartPackage } from "./host-restart"

const host = { assetType: "host", osId: "", osName: "Ubuntu 24.04" }
const pkg = (name: string, version: string, over: Partial<RestartPackage> = {}): RestartPackage =>
  ({ name, version, ecosystem: "Ubuntu:24.04", inUse: null, needsRestart: false, restartNeededBy: [], ...over })
const rpm = (version: string, inUse: boolean | null, name = "kernel-core") => pkg(name, version, { ecosystem: "AlmaLinux:9", inUse })
const deb = (abi: string, version: string, inUse: boolean | null) => pkg(`linux-image-${abi}`, version, { inUse })

describe("a reboot", () => {
  it.each([
    ["rpm: a newer kernel waits", [rpm("5.14.0-70.1.el9", true), rpm("5.14.0-687.58.1.el9_8", false)], "5.14.0-687.58.1.el9_8"],
    ["rpm: only the old one is left over", [rpm("4.18.0-553.el8_10", false), rpm("4.18.0-553.190.1.el8_10", true)], null],
    ["deb: a newer kernel waits, compared as numbers", [deb("6.8.0-99-generic", "6.8.0-99.99", true), deb("6.8.0-155-generic", "6.8.0-155.155", false)], "6.8.0-155.155"],
    ["deb: an unsigned image is of the same line", [deb("6.8.0-99-generic", "6.8.0-99.99", true), deb("unsigned-6.8.0-155-generic", "6.8.0-155.155", false)], "6.8.0-155.155"],
    ["deb: the names of Debian 13", [deb("6.12.74+deb13+1-cloud-amd64", "6.12.74-2", true), deb("6.12.80+deb13-cloud-amd64", "6.12.80-1", false)], "6.12.80-1"],
    ["deb: a newer kernel of another flavor", [deb("6.8.0-99-generic", "6.8.0-99.99", true), deb("7.0.0-1014-aws", "7.0.0-1014.14", false)], null],
    ["the running kernel is not known", [rpm("5.14.0-70.1.el9", null), rpm("5.14.0-687.58.1.el9_8", null)], null],
    ["none of the installed kernels runs (a container)", [rpm("5.14.0-70.1.el9", false), rpm("5.14.0-687.58.1.el9_8", false)], null],
    ["a metapackage and headers are no kernel", [deb("6.8.0-99-generic", "6.8.0-99.99", true), pkg("linux-image-generic", "6.8.0-155.155"), pkg("linux-headers-6.8.0-155-generic", "6.8.0-155.155")], null],
  ])("%s", (_, packages, installed) => {
    expect(restartState(host, packages)?.reboot?.installed ?? null).toBe(installed)
  })
})

describe("services", () => {
  const ssl = pkg("libssl3t64", "3", { inUse: true, needsRestart: true, restartNeededBy: ["ssh.service", "nginx.service", "bash"] })
  const libc = pkg("libc6", "2", { inUse: true, needsRestart: true, restartNeededBy: ["ssh.service", "systemd"] })

  it("counts each once and keeps processes outside a service apart", () => {
    const s = restartState(host, [ssl, libc])!
    expect(s).toMatchObject({ unknown: null, reboot: null, services: ["nginx.service", "ssh.service"], processes: ["bash", "systemd"] })
    expect(waitingLabel(s)).toBe("2 services")
    expect(restartKinds(s)).toEqual(["services"])
    expect(waitingLabel(restartState(host, [{ ...libc, restartNeededBy: ["systemd"] }])!)).toBe("1 process")
  })

  it("says so when an older heretix-cli did not name them", () => {
    const s = restartState(host, [{ ...ssl, restartNeededBy: [] }])!
    expect(waitingLabel(s)).toBe("Services")
    expect(restartKinds(s)).toEqual(["services"])
  })
})

it("tells unknown from nothing needed", () => {
  expect(restartKinds(restartState(host, [pkg("bash", "5")]))).toEqual(["unknown"])
  expect(restartKinds(restartState(host, [pkg("bash", "5", { inUse: true })]))).toEqual([])
})

it("does not say that none is needed for a host that stopped reporting, and keeps what is", () => {
  const stopped = { stopped: true }
  expect(restartState(host, [pkg("bash", "5", { inUse: true })], stopped)).toMatchObject({ unknown: "stale" })
  expect(restartKinds(restartState(host, [pkg("bash", "5", { inUse: true })], stopped))).toEqual(["unknown"])
  expect(restartState(host, [pkg("bash", "5")], stopped)).toMatchObject({ unknown: "facts" })
  expect(restartKinds(restartState(host, [rpm("1", true), rpm("2", false)], stopped))).toEqual(["reboot"])
  expect(restartKinds(restartState(host, [pkg("a", "1", { needsRestart: true })], stopped))).toEqual(["services"])
})

it.each([
  { ...host, assetType: "docker_image" },
  { ...host, osId: "manual", osName: "Manual Asset" },
  { ...host, osName: "Windows Server 2022" },
])("does not apply to %o", (asset) => {
  expect(restartState(asset, [rpm("1", true), rpm("2", false)])).toBeNull()
})

it("sorts a reboot first, then services, then unknown", () => {
  const services = (n: number) => pkg("a", "1", { needsRestart: true, restartNeededBy: Array.from({ length: n }, (_, i) => `s${i}.service`) })
  const reboot = [rpm("1", true), rpm("2", false)]
  const ranks = [[...reboot, services(1)], reboot, [services(3)], [services(1)], [pkg("a", "1")], [pkg("a", "1", { inUse: true })]].map((p) => restartRank(restartState(host, p)))
  expect(ranks).toEqual([...ranks].sort((a, b) => b - a))
  expect(new Set(ranks).size).toBe(ranks.length)
})

it("does not let a long list fill the page", () => {
  expect(nameList(Array.from({ length: 5000 }, (_, i) => `s${i}.service`))).toMatch(/s14\.service and 4985 more$/)
})

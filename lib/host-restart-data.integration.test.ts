import { describe, it, expect, beforeEach, afterAll } from "vitest"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { restartStates } from "./host-restart-data"

const pkg = (name: string, version: string, over = {}) => ({ name, version, rawVersion: version, ecosystem: "AlmaLinux:9", source: "rpm", deps: [], ...over })
const host = (hostname: string, packages: ReturnType<typeof pkg>[], over = {}) =>
  prisma.asset.create({ data: { name: hostname, hostname, osId: "almalinux", osName: "AlmaLinux 9", osVersionId: "9", assetType: "host", packages: { create: packages }, ...over } })

describe("restartStates", () => {
  beforeEach(resetDb)
  afterAll(() => prisma.$disconnect())

  it("gives each asset its own state, whatever the others have", async () => {
    const kernels = [pkg("kernel-core", "5.14.0-70.1.el9", { inUse: true }), pkg("kernel-core", "5.14.0-687.1.el9_8", { inUse: false })]
    const reboot = await host("reboot", kernels)
    const services = await host("services", [
      pkg("glibc", "2.34-290.el9_9.3", { inUse: true, needsRestart: true, restartNeededBy: ["sshd.service"] }),
      pkg("libgcc", "11.5.0-17.el9_9", { inUse: true, needsRestart: true, restartNeededBy: ["sshd.service", "systemd"] }),
    ])
    const fine = await host("fine", [pkg("bash", "5.1.8", { inUse: true })])
    const unknown = await host("unknown", [pkg("bash", "5.1.8")])
    const image = await host("image", kernels, { assetType: "docker_image" })

    const silent = await host("silent", [pkg("bash", "5.1.8", { inUse: true })])

    const states = await restartStates([
      ...[reboot, services, fine, unknown, image].map((a) => ({ ...a, schedule: "off" as const })),
      { ...silent, schedule: "stopped" },
    ])
    const none = { unknown: null, reboot: null, services: [], processes: [], unnamed: false }
    expect(states.get(reboot.id)).toEqual({ ...none, reboot: { running: "5.14.0-70.1.el9", installed: "5.14.0-687.1.el9_8" } })
    expect(states.get(services.id)).toEqual({ ...none, services: ["sshd.service"], processes: ["systemd"] })
    expect(states.get(fine.id)).toEqual(none)
    expect(states.get(unknown.id)).toEqual({ ...none, unknown: "facts" })
    expect(states.get(silent.id)).toEqual({ ...none, unknown: "stale" })
    expect(states.get(image.id)).toBeNull()
  })
})

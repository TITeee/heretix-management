import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { POST } from "./route"

// The scan an import starts has its own test (lib/scan-after-import.integration.test.ts).
vi.mock("@/lib/scan-after-import", () => ({ queueScanAfterImport: vi.fn().mockResolvedValue({ queued: true }) }))
vi.mock("@/lib/auth", () => ({
  auth: vi.fn().mockResolvedValue({ user: { id: "u1", email: "test@example.com", name: "Test User", role: "admin" } }),
}))

const MARK = [{ name: "heretix:scheduled", value: "true" }]
async function importSbom(properties?: unknown, type = "device") {
  const inventory = {
    bomFormat: "CycloneDX", specVersion: "1.6",
    // The host's clock is years behind: only this server's counts.
    metadata: { timestamp: "2020-01-01T00:00:00Z", component: { type, name: "web-01", version: "Debian 12" }, properties },
    components: [{ type: "library", name: "bash", version: "5.2", purl: "pkg:deb/debian/bash@5.2?distro=debian-12" }],
  }
  const res = await POST(new NextRequest("http://localhost/api/assets", { method: "POST", body: JSON.stringify({ inventory }) }))
  expect(res.status).toBeLessThan(300)
  return prisma.asset.findFirstOrThrow()
}

describe("POST /api/assets: a host that reports every night", () => {
  beforeEach(resetDb)
  afterAll(() => prisma.$disconnect())

  it("keeps when it last reported, by this server's clock, on a new and an existing asset", async () => {
    const before = Date.now()
    expect((await importSbom(MARK)).scheduledSeenAt!.getTime()).toBeGreaterThanOrEqual(before)
    await prisma.asset.updateMany({ data: { scheduledSeenAt: new Date(0), silentNotifiedAt: new Date() } })
    const again = await importSbom(MARK)
    expect(again.scheduledSeenAt!.getTime()).toBeGreaterThanOrEqual(before)
    expect(again.silentNotifiedAt).toBeNull()
  })

  it("stops watching a host whose SBOM no longer says so", async () => {
    await importSbom(MARK)
    expect(await importSbom()).toMatchObject({ scheduledSeenAt: null, scheduledApply: null })
  })

  it("keeps whether the host applies updates too, and only the value it knows", async () => {
    expect((await importSbom([...MARK, { name: "heretix:scheduled-apply", value: "kev" }])).scheduledApply).toBe("kev")
    expect((await importSbom(MARK)).scheduledApply).toBeNull()
    expect((await importSbom([...MARK, { name: "heretix:scheduled-apply", value: "<b>all</b>" }])).scheduledApply).toBeNull()
  })

  it("takes anything else for no mark", async () => {
    for (const p of [[{ name: "heretix:scheduled", value: "false" }], "heretix:scheduled", [null], {}]) {
      expect((await importSbom(p)).scheduledSeenAt).toBeNull()
    }
    expect((await importSbom(MARK, "container")).scheduledSeenAt).toBeNull()
  })
})

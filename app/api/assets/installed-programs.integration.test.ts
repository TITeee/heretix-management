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

const program = (name: string, version: string, publisher: string) => ({
  type: "application", name, version, scope: "excluded", purl: `pkg:generic/${encodeURIComponent(name)}@${version}`,
  supplier: { name: publisher }, properties: [{ name: "heretix:category", value: "installed-program" }, { name: "heretix:installed-for", value: "All users" }],
})
const os = { type: "library", name: "Windows Server 2022", version: "10.0.20348.6016", purl: "pkg:generic/microsoft/Windows%20Server%202022@10.0.20348.6016", properties: [{ name: "heretix:ecosystem", value: "advisory" }] }

async function importSbom(programs: object[]) {
  const inventory = { bomFormat: "CycloneDX", specVersion: "1.6", metadata: { component: { type: "device", name: "win-01", version: "Windows Server 2022" } }, components: [os, ...programs] }
  const res = await POST(new NextRequest("http://localhost/api/assets", { method: "POST", body: JSON.stringify({ inventory }) }))
  expect(res.status).toBeLessThan(300)
}
const stored = async () => (await prisma.installedProgram.findMany({ orderBy: { name: "asc" } })).map((p) => `${p.name} ${p.version} ${p.publisher} (${p.installedFor})`)

describe("POST /api/assets: installed programs", () => {
  beforeEach(resetDb)
  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("stores them apart from the packages and replaces the list on each import", async () => {
    await importSbom([program("7-Zip 24.08 (x64)", "24.08", "Igor Pavlov"), program("Agent", "1.0", "Example")])
    expect(await stored()).toEqual(["7-Zip 24.08 (x64) 24.08 Igor Pavlov (All users)", "Agent 1.0 Example (All users)"])
    expect((await prisma.package.findMany()).map((p) => p.name)).toEqual(["Windows Server 2022"])

    await importSbom([program("Agent", "2.0", "Example")])
    expect(await stored()).toEqual(["Agent 2.0 Example (All users)"])
    // Not packages, so no package history of them either.
    expect(await prisma.packageHistory.count()).toBe(0)

    await importSbom([])
    expect(await stored()).toEqual([])
  })

  it("goes with its asset", async () => {
    await importSbom([program("Agent", "1.0", "Example")])
    await prisma.asset.deleteMany()
    expect(await prisma.installedProgram.count()).toBe(0)
  })
})

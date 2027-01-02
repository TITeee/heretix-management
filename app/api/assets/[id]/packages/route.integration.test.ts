import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { scanAsset } from "@/lib/scan"
import { POST } from "./route"
import { PATCH, DELETE } from "./[pkgId]/route"

vi.mock("@/lib/auth", () => ({
  auth: vi.fn().mockResolvedValue({ user: { id: "u1", email: "op@example.com", name: "Op", role: "operator" } }),
}))
// The rescan after an edit asks heretix-api; here it only has to be asked for.
vi.mock("@/lib/scan-after-import", () => ({ queueScanAfterImport: vi.fn().mockResolvedValue({ queued: true }) }))
vi.mock("@/lib/scan", () => ({ scanAsset: vi.fn().mockResolvedValue({ newAlerts: 0, resolvedAlerts: 0, heldAlerts: 0, cutPackages: 0 }) }))
const mockedScan = vi.mocked(scanAsset)

const json = (method: string, body?: unknown) =>
  new NextRequest("http://localhost/api/assets/x/packages", { method, body: body === undefined ? undefined : JSON.stringify(body) })

describe("/api/assets/[id]/packages", () => {
  let assetId: string
  const add = (body: unknown, id = assetId) => POST(json("POST", body), { params: Promise.resolve({ id }) })
  const edit = (pkgId: string, body: unknown) => PATCH(json("PATCH", body), { params: Promise.resolve({ id: assetId, pkgId }) })
  const remove = (pkgId: string) => DELETE(json("DELETE"), { params: Promise.resolve({ id: assetId, pkgId }) })

  beforeEach(async () => {
    await resetDb()
    mockedScan.mockClear()
    assetId = (await prisma.asset.create({ data: { name: "fw", hostname: "fw", osId: "manual", osVersionId: "manual", osName: "Manual Asset" } })).id
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("adds a package by hand, and records it in the package history", async () => {
    const res = await add({ name: "FortiOS", version: "7.4.3", ecosystem: "advisory", cpe: "cpe:2.3:o:fortinet:fortios:7.4.3" })
    expect(res.status).toBe(201)
    expect(await res.json()).toMatchObject({ name: "FortiOS", version: "7.4.3", rawVersion: "7.4.3", source: "manual", cpe: "cpe:2.3:o:fortinet:fortios:7.4.3" })
    const history = await prisma.packageHistory.findFirstOrThrow({ where: { assetId } })
    expect(history).toMatchObject({ packageName: "FortiOS", action: "added", newVersion: "7.4.3" })

    expect((await add({ name: "FortiOS" })).status).toBe(400)
    expect((await add({ name: "FortiOS", version: "7.4.3" }, "missing")).status).toBe(404)
  })

  describe("editing", () => {
    async function withAlert() {
      const pkg = await prisma.package.create({ data: { assetId, name: "FortiOS", version: "7.4.3", rawVersion: "7.4.3", ecosystem: "advisory", source: "manual", deps: [] } })
      await prisma.alert.create({ data: { assetId, packageName: "FortiOS", packageVersion: "7.4.3", ecosystem: "advisory", externalId: "CVE-2025-59718", sources: ["advisory"], status: "in_progress", notes: "patch window on Friday" } })
      return pkg
    }

    it("changes the location or CPE alone without a rescan", async () => {
      const pkg = await withAlert()
      const res = await edit(pkg.id, { location: "rack 3", cpe: "" })
      expect(res.status).toBe(200)
      expect(await prisma.package.findUniqueOrThrow({ where: { id: pkg.id } })).toMatchObject({ location: "rack 3", cpe: null })
      expect(mockedScan).not.toHaveBeenCalled()
    })

    it("carries the open alerts to the new version and rescans, keeping their status and notes", async () => {
      const pkg = await withAlert()
      const res = await edit(pkg.id, { version: "7.4.9" })
      expect(res.status).toBe(200)
      expect(await prisma.package.findUniqueOrThrow({ where: { id: pkg.id } })).toMatchObject({ version: "7.4.9", rawVersion: "7.4.9" })
      const alert = await prisma.alert.findFirstOrThrow({ where: { assetId } })
      expect(alert).toMatchObject({ packageVersion: "7.4.9", status: "in_progress", notes: "patch window on Friday" })
      expect(mockedScan).toHaveBeenCalledWith(assetId)
    })

    it("keeps the edit when the rescan fails, and says so", async () => {
      const pkg = await withAlert()
      mockedScan.mockRejectedValueOnce(new Error("heretix-api is down"))
      const res = await edit(pkg.id, { version: "7.4.9" })
      expect(res.status).toBe(200)
      expect((await res.json()).scanError).toBe("heretix-api is down")
      expect((await prisma.package.findUniqueOrThrow({ where: { id: pkg.id } })).version).toBe("7.4.9")
    })

    it("refuses to make it a copy of another package on the asset, and answers 404 for none", async () => {
      const pkg = await withAlert()
      await prisma.package.create({ data: { assetId, name: "FortiOS", version: "7.4.9", rawVersion: "7.4.9", ecosystem: "advisory", source: "manual", deps: [] } })
      const res = await edit(pkg.id, { version: "7.4.9" })
      expect(res.status).toBe(409)
      expect((await prisma.package.findUniqueOrThrow({ where: { id: pkg.id } })).version).toBe("7.4.3")
      expect(mockedScan).not.toHaveBeenCalled()
      expect((await edit("missing", { version: "1" })).status).toBe(404)
    })
  })

  it("deletes a package with its alerts, records the removal, and leaves the asset's other alerts", async () => {
    const pkg = await prisma.package.create({ data: { assetId, name: "FortiOS", version: "7.4.3", rawVersion: "7.4.3", ecosystem: "advisory", source: "manual", deps: [] } })
    await prisma.alert.create({ data: { assetId, packageName: "FortiOS", packageVersion: "7.4.3", ecosystem: "advisory", externalId: "CVE-1", sources: ["advisory"] } })
    await prisma.alert.create({ data: { assetId, packageName: "PAN-OS", packageVersion: "11.1.0", ecosystem: "advisory", externalId: "CVE-2", sources: ["advisory"] } })
    expect((await remove(pkg.id)).status).toBe(204)
    expect(await prisma.package.count({ where: { assetId } })).toBe(0)
    expect((await prisma.alert.findMany({ where: { assetId } })).map((a) => a.externalId)).toEqual(["CVE-2"])
    expect(await prisma.packageHistory.findFirstOrThrow({ where: { assetId, action: "removed" } })).toMatchObject({ packageName: "FortiOS", ecosystem: "advisory", oldVersion: "7.4.3" })
    expect((await remove(pkg.id)).status).toBe(404)
    expect(await prisma.packageHistory.count({ where: { action: "removed" } })).toBe(1)
  })
})

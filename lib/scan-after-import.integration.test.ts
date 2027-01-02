import { describe, it, expect, beforeEach, afterEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { auth } from "@/lib/auth"
import { batchSearch } from "@/lib/heretix-api"
import { generateApiToken, hashApiToken } from "@/lib/api-token"
import { scanQueue } from "@/lib/scan-queue"
import { POST as importSbom } from "@/app/api/assets/route"
import { POST as importCsv } from "@/app/api/assets/import-csv/route"
import { POST as addPackage } from "@/app/api/assets/[id]/packages/route"
import { GET as scanState, POST as runScan } from "@/app/api/assets/[id]/scan/route"

vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
vi.mock("@/lib/slack", () => ({ notifySlackIfNeeded: vi.fn().mockResolvedValue(undefined) }))
vi.mock("@/lib/heretix-api", async () => ({
  ...(await vi.importActual<typeof import("@/lib/heretix-api")>("@/lib/heretix-api")),
  batchSearch: vi.fn().mockResolvedValue([]),
  searchAllByCPE: vi.fn().mockResolvedValue({ results: [], total: 0, truncated: false, complete: true }),
}))

const sbom = (hostname: string, version = "4.17.20") => ({
  bomFormat: "CycloneDX",
  metadata: { component: { "bom-ref": "root", type: "container", name: hostname } },
  components: [{ "bom-ref": "l", type: "library", name: "lodash", version, purl: `pkg:npm/lodash@${version}` }],
})

let token = ""
const post = (body: unknown, query = "") => importSbom(new NextRequest(`http://localhost/api/assets${query}`, {
  method: "POST", headers: { authorization: `Bearer ${token}` }, body: JSON.stringify(body),
}))
const params = (id: string) => ({ params: Promise.resolve({ id }) })
const stateOf = async (id: string) =>
  (await (await scanState(new NextRequest(`http://localhost/api/assets/${id}/scan`), params(id))).json()).state
const idle = () => vi.waitFor(() => expect(scanQueue().running + scanQueue().waiting).toBe(0), { timeout: 10_000 })
const settled = async (audits: number) => {
  await idle()
  await vi.waitFor(async () => expect(await prisma.auditLog.count({ where: { action: "asset_scanned" } })).toBe(audits), { timeout: 5_000 })
}
const pause = () => prisma.setting.create({ data: { key: "SCANS_PAUSED", value: "true" } })

/** Holds every scan at its search until released. */
function holdSearches() {
  let release!: () => void
  const held = new Promise<void>((r) => { release = r })
  vi.mocked(batchSearch).mockImplementation(async () => { await held; return [] })
  return release
}

describe("the scan after an import", () => {
  beforeEach(async () => {
    await resetDb()
    vi.mocked(auth).mockResolvedValue({ user: { id: "u1", email: "u@example.com", name: "U", role: "admin" } } as never)
    vi.mocked(batchSearch).mockReset().mockResolvedValue([])
    token = generateApiToken()
    await prisma.apiToken.create({
      data: { name: "ci", tokenHash: hashApiToken(token), prefix: token.slice(0, 8), scopes: ["import"], expiresAt: new Date(Date.now() + 86_400_000) },
    })
  })
  afterEach(idle)
  afterAll(() => prisma.$disconnect())

  it("runs in the background: the import answers first, and says nothing of what the scan finds", async () => {
    const release = holdSearches()
    const res = await post(sbom("web"))
    expect(res.status).toBe(201)
    const body = await res.json()
    expect(body.scan).toEqual({ queued: true })
    await vi.waitFor(() => expect(batchSearch).toHaveBeenCalledTimes(1))
    expect(await stateOf(body.id)).toBe("running")

    release()
    await settled(1)
    expect(await stateOf(body.id)).toBeNull()
    expect(await prisma.scanJob.findMany()).toMatchObject([{ assetId: body.id, status: "completed" }])
    expect(await prisma.auditLog.findFirst({ where: { action: "asset_scanned" } })).toMatchObject({ userEmail: "api-token:ci", target: "web" })
  })

  it("cannot be used to fill the queue: importing one asset over and over leaves one scan waiting, which reads the last import", async () => {
    const release = holdSearches()
    const { id } = await (await post(sbom("web", "1.0.0"))).json()
    await vi.waitFor(() => expect(batchSearch).toHaveBeenCalledTimes(1))
    for (let i = 1; i <= 10; i++) expect((await post(sbom("web", `1.0.${i}`))).status).toBe(200)
    expect(scanQueue().waiting).toBe(1)
    expect(await stateOf(id)).toBe("waiting")

    release()
    await settled(2)
    expect(await prisma.scanJob.count()).toBe(2)
    expect(JSON.stringify(vi.mocked(batchSearch).mock.calls[1])).toContain("1.0.10")
  })

  it("gives an import token no way to start a scan without importing", async () => {
    const { id } = await (await post(sbom("web"))).json()
    await settled(1)
    const req = () => new NextRequest(`http://localhost/api/assets/${id}/scan`, { method: "POST", headers: { authorization: `Bearer ${token}` } })
    expect((await runScan(req(), params(id))).status).toBe(403)
    expect((await post(sbom("web"), "?scan=true")).status).toBe(403)
    expect((await post({ inventory: sbom("web"), dryRun: true })).status).toBe(200)
    await idle()
    expect(await prisma.scanJob.count()).toBe(1)
  })

  it("does not run while automatic scans are paused, and says so", async () => {
    await pause()
    const res = await post(sbom("web"))
    expect(res.status).toBe(201)
    expect((await res.json()).scan).toMatchObject({ paused: true })
    await idle()
    expect(await prisma.scanJob.count()).toBe(0)
  })

  it("does not run when scans were paused while it waited", async () => {
    const release = holdSearches()
    await post(sbom("a"))
    await vi.waitFor(() => expect(batchSearch).toHaveBeenCalledTimes(1))
    await post(sbom("b"))
    await pause()
    release()
    await settled(1)
    expect(await prisma.scanJob.count()).toBe(1)
  })

  it("keeps the import when it fails, with the error in the scan history, and scans the next asset", async () => {
    vi.mocked(batchSearch).mockRejectedValueOnce(new Error("heretix-api unreachable"))
    const { id } = await (await post(sbom("a"))).json()
    await idle()
    expect(await prisma.scanJob.findFirst({ where: { assetId: id } })).toMatchObject({ status: "failed", errorMsg: expect.stringContaining("unreachable") })
    await post(sbom("b"))
    await settled(1)
    expect(await prisma.asset.count()).toBe(2)
  })

  it("is dropped quietly when the asset was deleted while it waited", async () => {
    const release = holdSearches()
    await post(sbom("a"))
    await vi.waitFor(() => expect(batchSearch).toHaveBeenCalledTimes(1))
    const { id } = await (await post(sbom("b"))).json()
    await prisma.asset.delete({ where: { id } })
    release()
    await settled(1)
    expect(await prisma.scanJob.count()).toBe(1)
  })

  describe("adding a package by hand", () => {
    const add = (id: string, version: string) => addPackage(new NextRequest(`http://localhost/api/assets/${id}/packages`, {
      method: "POST", body: JSON.stringify({ name: "lodash", version, ecosystem: "npm" }),
    }), params(id))
    const manual = (hostname = "fw") => prisma.asset.create({ data: { name: hostname, hostname, osId: "manual", osVersionId: "manual", osName: "Manual Asset" } })

    it("is followed by a scan, so that it does not show as having no findings", async () => {
      vi.mocked(batchSearch).mockResolvedValue([{
        package: "lodash", version: "4.17.20", ecosystem: "npm",
        vulnerabilities: [{ id: "CVE-2026-1", externalId: "CVE-2026-1", sources: ["osv"], severity: "HIGH", fixedVersion: "4.17.21" }],
      }] as never)
      const { id } = await manual()
      const res = await add(id, "4.17.20")
      expect(res.status).toBe(201)
      expect(await res.json()).toMatchObject({ name: "lodash", scan: { queued: true } })
      await settled(1)
      expect(await prisma.scanJob.findMany()).toMatchObject([{ assetId: id, status: "completed" }])
      expect(await prisma.alert.findMany({ where: { assetId: id } })).toMatchObject([{ externalId: "CVE-2026-1", packageVersion: "4.17.20" }])
      expect((await prisma.auditLog.findFirst({ where: { action: "asset_scanned" } }))).toMatchObject({ userEmail: "u@example.com", detail: expect.stringContaining("(after adding a package)") })
    })

    it("cannot be used to fill the queue: many packages leave one scan waiting, which reads them all", async () => {
      const release = holdSearches()
      const { id } = await manual()
      await add(id, "1.0.0")
      await vi.waitFor(() => expect(batchSearch).toHaveBeenCalledTimes(1))
      for (let i = 1; i <= 10; i++) expect((await add(id, `1.0.${i}`)).status).toBe(201)
      expect(scanQueue().waiting).toBe(1)
      release()
      await settled(2)
      expect(JSON.stringify(vi.mocked(batchSearch).mock.calls[1])).toContain("1.0.10")
    })

    it("does not scan while automatic scans are paused, nor for a refused package", async () => {
      await pause()
      const { id } = await manual()
      const res = await add(id, "1.0.0")
      expect(res.status).toBe(201)
      expect((await res.json()).scan).toMatchObject({ paused: true })
      await prisma.setting.deleteMany()
      expect((await add(id, "")).status).toBe(400)
      vi.mocked(auth).mockResolvedValue(null as never)
      expect((await add(id, "2.0.0")).status).toBe(401)
      await idle()
      expect(await prisma.scanJob.count()).toBe(0)
    })
  })

  it("follows a CSV import, once per asset, but not its preview or a skipped row", async () => {
    const row = (hostname: string, version = "7.4.3") => ({ name: "", hostname, asset_type: "host", vendor: "fortinet", product: "FortiOS", version, tags: "" })
    const csv = (rows: unknown[], commit: boolean) => importCsv(new NextRequest("http://localhost/api/assets/import-csv", { method: "POST", body: JSON.stringify({ rows, commit }) }))
    await csv([row("fw-1")], false)
    expect(scanQueue().running + scanQueue().waiting).toBe(0)
    await csv([row("fw-1"), row("fw-1", "7.2.1"), row("fw-2")], true)
    await settled(2)
    expect(await prisma.scanJob.count()).toBe(2)
    await csv([row("fw-1")], true)
    await idle()
    expect(await prisma.scanJob.count()).toBe(2)
  })
})

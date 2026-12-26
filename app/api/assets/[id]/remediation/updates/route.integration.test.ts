import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { GET } from "./route"

vi.mock("@/lib/auth", () => ({
  auth: vi.fn().mockResolvedValue({ user: { id: "u1", email: "test@example.com", name: "Test User", role: "admin" } }),
}))
const getVulnerabilityById = vi.fn()
vi.mock("@/lib/heretix-api", () => ({ getVulnerabilityById: (id: string) => getVulnerabilityById(id) }))

const WIN = "Windows Server 2022"
const NET = "Microsoft .NET Framework 3.5 on Windows Server 2022"
const detail = (product: string, fixedBuild: string, kb: string) => ({ advisoryVulnerabilities: [{ source: "advisory-microsoft", rawData: { fixes: [{ product, fixedBuild, kb }] } }] })

async function get(id: string) {
  const res = await GET(new NextRequest(`http://localhost/api/assets/${id}/remediation/updates`), { params: Promise.resolve({ id }) })
  return { status: res.status, body: await res.json() }
}

async function setup() {
  const asset = await prisma.asset.create({ data: { name: "win", hostname: "win", assetType: "host", osId: "windows", osVersionId: "2022", osName: "Windows Server 2022" } })
  const base = { assetId: asset.id, ecosystem: "advisory", sources: ["advisory-microsoft"], severity: "HIGH", cvssScore: 7.5 }
  const add = (packageName: string, packageVersion: string, externalId: string, fixedVersion: string) =>
    prisma.alert.create({ data: { ...base, packageName, packageVersion, externalId, fixedVersion } })
  await add(WIN, "10.0.20348.5761", "CVE-2026-1", "10.0.20348.5870")
  await add(WIN, "10.0.20348.5761", "CVE-2026-2", "10.0.20348.6019")
  await add(WIN, "10.0.20348.5761", "CVE-2026-3", "10.0.20348.6019")
  await add(NET, "2.0.50727.9000", "CVE-2026-4", "2.0.50727.9188")
  await add(NET, "2.0.50727.9000", "CVE-2026-5", "2.0.50727.9188")
  await add("FortiOS", "7.4.3", "CVE-2026-6", "7.4.8")
  return asset
}

describe("GET /api/assets/[id]/remediation/updates", () => {
  beforeEach(async () => {
    await resetDb()
    getVulnerabilityById.mockReset()
  })
  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("reads the KBs at each Microsoft product's target build, and asks about nothing else", async () => {
    getVulnerabilityById.mockImplementation(async (id: string) =>
      id === "CVE-2026-4" ? detail(NET, "2.0.50727.9188", "5127693")
        : id === "CVE-2026-5" ? detail(NET, "2.0.50727.9188", "5127687")
          : detail(WIN, "10.0.20348.6019", "5143584"))
    const { status, body } = await get((await setup()).id)
    expect(status).toBe(200)
    expect(body.updates).toHaveLength(2)
    expect(body.updates).toContainEqual({ product: WIN, version: "10.0.20348.6019", kbs: ["5143584"], failed: false })
    expect(body.updates).toContainEqual({ product: NET, version: "2.0.50727.9188", kbs: ["5127687", "5127693"], failed: false })
    // One finding is enough for a Windows Server build.
    expect(getVulnerabilityById.mock.calls.map((c) => c[0]).sort()).toEqual(["CVE-2026-3", "CVE-2026-4", "CVE-2026-5"])
  })

  it("answers with failed when heretix-api cannot be asked", async () => {
    getVulnerabilityById.mockRejectedValue(new Error("down"))
    const { status, body } = await get((await setup()).id)
    expect(status).toBe(200)
    expect(body.updates).toContainEqual({ product: WIN, version: "10.0.20348.6019", kbs: [], failed: true })
  })

  it("gives 404 for an unknown asset", async () => {
    expect((await get("nope")).status).toBe(404)
  })
})

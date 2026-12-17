import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { auth } from "@/lib/auth"
import { generateApiToken, hashApiToken } from "@/lib/api-token"
import { GET } from "./route"

vi.mock("@/lib/auth", () => ({ auth: vi.fn().mockResolvedValue(null) }))
const getVulnerabilityById = vi.fn()
vi.mock("@/lib/heretix-api", () => ({ getVulnerabilityById: (id: string) => getVulnerabilityById(id) }))
const mockedAuth = vi.mocked(auth)

const DAY = 24 * 60 * 60 * 1000
async function token(scopes: string[], opts: { revoked?: boolean } = {}) {
  const t = generateApiToken()
  await prisma.apiToken.create({
    data: { name: "ops-patch", tokenHash: hashApiToken(t), prefix: t.slice(0, 8), scopes, expiresAt: new Date(Date.now() + 30 * DAY), revokedAt: opts.revoked ? new Date() : null },
  })
  return t
}
const request = (q: Record<string, string>, bearer?: string) =>
  new NextRequest(`http://localhost/api/remediation/plan?${new URLSearchParams(q)}`, { headers: bearer ? { authorization: `Bearer ${bearer}` } : {} })

async function setup(assetType = "host") {
  const asset = await prisma.asset.create({
    data: { name: "web-01", hostname: "web-01", assetType, osId: "rhel", osVersionId: "9", osName: "RHEL 9" },
  })
  const base = { assetId: asset.id, ecosystem: "Red Hat:9", sources: ["osv"], severity: "HIGH", cvssScore: 7.5 }
  await prisma.alert.create({ data: { ...base, packageName: "openssh-server", packageVersion: "8.7p1-38.el9", externalId: "CVE-2026-1001", sourcePackage: "openssh", fixedVersion: "8.7p1-45.el9", isKev: true } })
  await prisma.alert.create({ data: { ...base, packageName: "gawk", packageVersion: "5.1.0-6.el9", externalId: "CVE-2026-1002", fixStatus: "deferred" } })
  await prisma.package.createMany({
    data: [
      { assetId: asset.id, name: "openssh-server", version: "8.7p1-38.el9", rawVersion: "8.7p1-38.el9", ecosystem: "Red Hat:9", source: "rpm", deps: [], sourcePackage: "openssh", inUse: true, usedBy: ["sshd.service"] },
      { assetId: asset.id, name: "openssh-clients", version: "8.7p1-38.el9", rawVersion: "8.7p1-38.el9", ecosystem: "Red Hat:9", source: "rpm", deps: [], sourcePackage: "openssh", inUse: false },
      { assetId: asset.id, name: "gawk", version: "5.1.0-6.el9", rawVersion: "5.1.0-6.el9", ecosystem: "Red Hat:9", source: "rpm", deps: [], inUse: false },
    ],
  })
  return asset
}

describe("GET /api/remediation/plan", () => {
  beforeEach(async () => {
    await resetDb()
    getVulnerabilityById.mockClear()
    mockedAuth.mockResolvedValue(null as never)
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("gives a token with the remediate scope the host's OS updates as data, and records who read them", async () => {
    const asset = await setup()
    const res = await GET(request({ hostname: "web-01" }, await token(["remediate"])))
    expect(res.status).toBe(200)
    expect(res.headers.get("cache-control")).toBe("no-store")
    const body = await res.json()
    expect(body).toMatchObject({ schema: 1, asset: { id: asset.id, hostname: "web-01" }, alertCount: 2, kevCount: 1, notApplied: { noFix: 1 } })
    expect(body.steps).toHaveLength(1)
    expect(body.steps[0]).toMatchObject({
      sourcePackage: "openssh",
      manager: "dnf",
      // Every binary of the source package, not only the vulnerable one.
      packages: ["openssh-clients", "openssh-server"],
      findings: { total: 1, kev: 1 },
      restart: { known: true, services: ["sshd.service"], processes: [] },
    })
    expect(JSON.stringify(body)).not.toMatch(/dnf upgrade/)
    // Workarounds are for people: none is read for the cli.
    expect(getVulnerabilityById).not.toHaveBeenCalled()

    const audit = await prisma.auditLog.findFirst({ where: { action: "remediation_plan_fetched" } })
    expect(audit).toMatchObject({ userId: null, userEmail: "api-token:ops-patch", target: "web-01", detail: "1 step(s), 2 finding(s)" })
  })

  it("refuses a token without the scope, a revoked one, and no credentials", async () => {
    await setup()
    expect((await GET(request({ hostname: "web-01" }, await token(["import", "scan"])))).status).toBe(403)
    expect((await GET(request({ hostname: "web-01" }, await token(["remediate"], { revoked: true })))).status).toBe(401)
    expect((await GET(request({ hostname: "web-01" }))).status).toBe(401)
    expect(await prisma.auditLog.count({ where: { action: "remediation_plan_fetched" } })).toBe(0)
  })

  it("answers a signed-in user too", async () => {
    await setup()
    mockedAuth.mockResolvedValue({ user: { id: "u1", email: "test@example.com", name: "T", role: "admin" } } as never)
    const res = await GET(request({ hostname: "web-01" }))
    expect(res.status).toBe(200)
    expect((await prisma.auditLog.findFirstOrThrow({ where: { action: "remediation_plan_fetched" } })).userEmail).toBe("test@example.com")
  })

  it("asks for a hostname, knows no asset it was not given, and has no plan for an image", async () => {
    const t = await token(["remediate"])
    expect((await GET(request({}, t))).status).toBe(400)
    expect((await GET(request({ hostname: "nobody" }, t))).status).toBe(404)
    await setup("docker_image")
    const res = await GET(request({ hostname: "web-01" }, t))
    expect(res.status).toBe(400)
    expect((await res.json()).error).toMatch(/building it again/)
  })
})

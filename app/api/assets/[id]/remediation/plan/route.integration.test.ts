import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { GET } from "./route"

vi.mock("@/lib/auth", () => ({
  auth: vi.fn().mockResolvedValue({ user: { id: "u1", email: "test@example.com", name: "Test User", role: "admin" } }),
}))

// The CVE detail heretix-api returns, with Red Hat VEX's workaround for the no-fix finding.
const getVulnerabilityById = vi.fn(async (id: string) => (id === "CVE-2026-1002"
  ? { advisoryVulnerabilities: [{ source: "red-hat-vex", externalId: "CVE-2026-1002", workaround: "Do not run gawk on untrusted input.", affectedProducts: [] }] }
  : { advisoryVulnerabilities: [] }))
vi.mock("@/lib/heretix-api", () => ({ getVulnerabilityById: (id: string) => getVulnerabilityById(id) }))

const params = (id: string) => ({ params: Promise.resolve({ id }) })
const request = (assetId: string, q: Record<string, string>) =>
  new NextRequest(`http://localhost/api/assets/${assetId}/remediation/plan?${new URLSearchParams(q)}`)

async function setup(assetType = "host") {
  const asset = await prisma.asset.create({
    data: { name: "web-01", hostname: "web-01", assetType, osId: "rhel", osVersionId: "9", osName: "RHEL 9" },
  })
  const base = { assetId: asset.id, ecosystem: "Red Hat:9", sources: ["osv"], severity: "HIGH", cvssScore: 7.5 }
  await prisma.alert.create({ data: { ...base, packageName: "openssh-server", packageVersion: "8.7p1-38.el9", externalId: "CVE-2026-1001", sourcePackage: "openssh", fixedVersion: "8.7p1-45.el9" } })
  await prisma.alert.create({ data: { ...base, packageName: "gawk", packageVersion: "5.1.0-6.el9", externalId: "CVE-2026-1002", fixStatus: "deferred" } })
  await prisma.alert.create({ data: { ...base, packageName: "curl", packageVersion: "7.76.1-1", externalId: "CVE-2026-1003", status: "resolved", fixedVersion: "7.76.1-30" } })
  await prisma.package.createMany({
    data: [
      { assetId: asset.id, name: "openssh-server", version: "8.7p1-38.el9", rawVersion: "8.7p1-38.el9", ecosystem: "Red Hat:9", source: "rpm", deps: [], sourcePackage: "openssh", inUse: true, usedBy: ["sshd.service"] },
      { assetId: asset.id, name: "openssh-clients", version: "8.7p1-38.el9", rawVersion: "8.7p1-38.el9", ecosystem: "Red Hat:9", source: "rpm", deps: [], sourcePackage: "openssh", inUse: false },
      { assetId: asset.id, name: "gawk", version: "5.1.0-6.el9", rawVersion: "5.1.0-6.el9", ecosystem: "Red Hat:9", source: "rpm", deps: [], inUse: false },
    ],
  })
  return asset
}

describe("GET /api/assets/[id]/remediation/plan", () => {
  beforeEach(async () => {
    await resetDb()
    getVulnerabilityById.mockClear()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("writes the whole plan as Markdown, with the workarounds read from heretix-api, and records it", async () => {
    const asset = await setup()
    const res = await GET(request(asset.id, { format: "md" }), params(asset.id))
    expect(res.status).toBe(200)
    expect(res.headers.get("content-type")).toContain("text/markdown")
    expect(res.headers.get("content-disposition")).toMatch(/attachment; filename="remediation-web-01-\d{4}-\d{2}-\d{2}\.md"/)
    const md = await res.text()
    expect(md).toContain("## 1. Update openssh")
    // Every binary of the source package, not only the vulnerable one.
    expect(md).toContain("dnf upgrade -y 'openssh-clients' 'openssh-server'")
    expect(md).toContain("sshd.service")
    expect(md).toContain("No fix available: Fix deferred")
    expect(md).toContain("Do not run gawk on untrusted input.")
    expect(md).toContain("All 2 open finding(s) are in exactly one step")
    expect(md).not.toContain("CVE-2026-1003")
    // Only the no-fix finding's advisories are read; an OS update needs none.
    expect(getVulnerabilityById.mock.calls.map((c) => c[0])).toEqual(["CVE-2026-1002"])

    const audit = await prisma.auditLog.findFirst({ where: { action: "remediation_plan_exported" } })
    expect(audit).toMatchObject({ target: "web-01", detail: "md: 2 step(s), 2 finding(s)" })
  })

  it("writes a host's OS updates as a script that checks by default", async () => {
    const asset = await setup()
    const sh = await (await GET(request(asset.id, { format: "sh" }), params(asset.id))).text()
    expect(sh).toContain('MODE="${MODE:-check}"')
    expect(sh).toContain(`dnf check-update 'openssh-clients' 'openssh-server' || [ "$?" -eq 100 ]`)
    expect(sh).toContain("1 more step(s) of the plan are not OS updates")
  })

  it("gives no script for an image, which is rebuilt instead", async () => {
    const asset = await setup("docker_image")
    const res = await GET(request(asset.id, { format: "sh" }), params(asset.id))
    expect(res.status).toBe(400)
    const md = await (await GET(request(asset.id, { format: "md" }), params(asset.id))).text()
    expect(md).toContain("docker build --pull --no-cache")
  })

  it("gives no script for an asset with no OS package to update, such as an appliance", async () => {
    const asset = await prisma.asset.create({ data: { name: "FortiOS", hostname: "fw-01", assetType: "host", osId: "manual", osVersionId: "", osName: "Manual Asset" } })
    await prisma.package.create({ data: { assetId: asset.id, name: "FortiOS", version: "7.2.5", rawVersion: "7.2.5", ecosystem: "", source: "manual", deps: [] } })
    await prisma.alert.create({ data: { assetId: asset.id, packageName: "FortiOS", packageVersion: "7.2.5", ecosystem: "", sources: ["advisory-fortinet"], externalId: "CVE-2026-3001", fixedVersion: "7.2.8" } })
    const res = await GET(request(asset.id, { format: "sh" }), params(asset.id))
    expect(res.status).toBe(400)
    expect((await res.json()).error).toContain("No OS package update")
    const md = await (await GET(request(asset.id, { format: "md" }), params(asset.id))).text()
    expect(md).toContain("Change request draft")
  })

  it("writes one group when asked, and says when it is gone", async () => {
    const asset = await setup()
    const md = await (await GET(request(asset.id, { format: "md", section: "noFix", key: "deferred" }), params(asset.id))).text()
    expect(md).toContain("No fix available: Fix deferred")
    expect(md).not.toContain("Update openssh")

    const gone = await GET(request(asset.id, { format: "md", section: "noFix", key: "will_not_fix" }), params(asset.id))
    expect(gone.status).toBe(404)
  })

  it("refuses an unknown format, a section without a key, and an unknown asset", async () => {
    const asset = await setup()
    expect((await GET(request(asset.id, { format: "pdf" }), params(asset.id))).status).toBe(400)
    expect((await GET(request(asset.id, { format: "md", section: "noFix" }), params(asset.id))).status).toBe(400)
    expect((await GET(request("nope", { format: "md" }), params("nope"))).status).toBe(404)
  })
})

import { afterAll, beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"

vi.mock("@/lib/auth", () => ({ auth: vi.fn().mockResolvedValue({ user: { id: "u1", email: "admin@example.com", role: "admin" } }) }))
vi.mock("@/lib/slack", () => ({ notifySlackIfNeeded: vi.fn().mockResolvedValue(undefined) }))
const { batchSearch } = vi.hoisted(() => ({ batchSearch: vi.fn() }))
vi.mock("@/lib/heretix-api", async (original) => ({ ...(await original<typeof import("@/lib/heretix-api")>()), batchSearch }))

import { GET as listAssets, POST as importAsset } from "./route"
import { GET as remediation } from "./[id]/remediation/route"

const props = (o: Record<string, string>) => Object.entries(o).map(([name, value]) => ({ name, value }))

function sbom(timestamp: string, withBase: boolean, libssl = "3.0.1") {
  return {
    bomFormat: "CycloneDX",
    metadata: {
      timestamp,
      component: { type: "container", name: "app", properties: withBase ? props({ "heretix:newest-base": "node:22-slim", "heretix:newest-base-built": "2026-12-19T00:00:00Z", "heretix:newest-base-ecosystem": "Debian:12" }) : [] },
    },
    components: [
      { type: "operating-system", name: "debian", version: "12" },
      { type: "library", name: "libssl3", version: libssl, purl: `pkg:deb/debian/libssl3@${libssl}?distro=debian-12`, properties: props({ "heretix:source-package": "openssl", ...(withBase && libssl === "3.0.1" ? { "heretix:newest-base-version": "3.0.9" } : {}) }) },
      { type: "library", name: "lodash", version: "4.17.20", purl: "pkg:npm/lodash@4.17.20" },
    ],
  }
}

async function upload(body: object) {
  const res = await importAsset(new NextRequest("http://localhost/api/assets?scan=true", { method: "POST", body: JSON.stringify(body) }))
  return { status: res.status, body: await res.json() }
}
async function plan(id: string) {
  const res = await remediation(new NextRequest(`http://localhost/api/assets/${id}/remediation`), { params: Promise.resolve({ id }) })
  return await res.json()
}

const FINDINGS: Record<string, [id: string, fix: string | null][]> = {
  "libssl3 3.0.1": [["CVE-1", "3.0.5"], ["CVE-2", "3.1.0"], ["CVE-3", null]],
  "libssl3 3.0.9": [["CVE-2", "3.1.0"]],
  "lodash 4.17.20": [["CVE-4", "4.17.21"]],
}
const answer = async (sent: { package: string; version: string; ecosystem: string }[]) => sent.map((p) => ({
  ...p, truncated: false,
  vulnerabilities: (FINDINGS[`${p.package} ${p.version}`] ?? []).map(([id, fixedVersion]) => ({ id, externalId: id, source: "osv", sources: ["osv"], severity: "HIGH", cvssScore: 7.5, aliases: [], fixedVersion })),
}))

describe("an image collected with --check-rebuild", () => {
  beforeEach(async () => {
    await resetDb()
    batchSearch.mockReset().mockImplementation(answer)
  })

  afterAll(() => prisma.$disconnect())

  it("has the alerts a rebuild clears in one change, all of them still open", async () => {
    const { status, body } = await upload(sbom("2027-01-02T00:00:00Z", true))
    expect(status).toBe(201)
    expect(body).not.toHaveProperty("newestBase")
    const d = await plan(body.id)
    expect(d.newestBase).toEqual({ name: "node:22-slim", built: "2026-12-19T00:00:00.000Z", checkedAt: "2027-01-02T00:00:00.000Z", compared: true })
    expect(d.plan.actions.map((a: { kind: string; count: number }) => [a.kind, a.count]).sort()).toEqual([["image_rebuild", 1], ["os_update", 1], ["package_update", 1]])
    expect(d.plan.noFix).toHaveLength(1)
    // The newest base's versions raise no alert, and close none.
    expect(await prisma.alert.count({ where: { status: "open" } })).toBe(4)
    expect(await prisma.alert.count({ where: { packageVersion: "3.0.9" } })).toBe(0)
    const list = await (await listAssets(new NextRequest("http://localhost/api/assets"))).json()
    expect(list[0]).not.toHaveProperty("newestBase")
  })

  it("forgets it with an SBOM that does not say", async () => {
    const { body } = await upload(sbom("2027-01-02T00:00:00Z", true))
    await upload(sbom("2027-01-03T00:00:00Z", false))
    const d = await plan(body.id)
    expect(d.newestBase).toBeNull()
    expect(d.plan.actions.map((a: { kind: string }) => a.kind)).not.toContain("image_rebuild")
  })

  it("finishes the scan when the newest base cannot be asked about, and says it is not compared", async () => {
    batchSearch.mockImplementation(async (sent) => {
      if (sent.some((p: { version: string }) => p.version === "3.0.9")) throw new Error("heretix-api batch error: 503")
      return answer(sent)
    })
    const { status, body } = await upload(sbom("2027-01-02T00:00:00Z", true))
    expect(status).toBe(201)
    expect(await plan(body.id)).toMatchObject({ newestBase: { compared: false } })
    expect(await prisma.scanJob.findFirst()).toMatchObject({ status: "completed" })
    expect(await prisma.alert.count()).toBe(4)
  })

  it("does not write over what an import during the scan brought", async () => {
    const { body } = await upload(sbom("2027-01-02T00:00:00Z", true))
    const later = new Date("2027-01-05T00:00:00Z")
    const { scanAsset } = await import("@/lib/scan")
    batchSearch.mockImplementation(async (sent) => {
      await prisma.asset.update({ where: { id: body.id }, data: { inventoryAt: later, newestBase: { name: "node:24-slim", built: null, packages: [], left: null } } })
      return answer(sent)
    })
    await scanAsset(body.id)
    expect((await prisma.asset.findUniqueOrThrow({ where: { id: body.id } })).newestBase).toMatchObject({ name: "node:24-slim", left: null })
  })
})

import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { auth } from "@/lib/auth"
import { generateApiToken, hashApiToken } from "@/lib/api-token"
import { PATCH as patchAsset, DELETE as deleteAsset } from "./assets/[id]/route"
import { PATCH as patchAlert } from "./alerts/[id]/route"
import { POST as bulk } from "./alerts/bulk/route"
import { POST as tagAssets } from "./tags/[id]/assets/route"
import { POST as importAsset } from "./assets/route"
import { POST as scan } from "./assets/[id]/scan/route"
import { POST as createTag } from "./tags/route"
import { POST as assetTags } from "./assets/[id]/tags/route"
import { DELETE as deleteTeam } from "./teams/[id]/route"
import { POST as importCsv } from "./assets/import-csv/route"

vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
vi.mock("@/lib/heretix-api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/heretix-api")>("@/lib/heretix-api")
  return { ...actual, batchSearch: vi.fn().mockResolvedValue([]), searchByCPE: vi.fn().mockResolvedValue({ results: [] }) }
})
vi.mock("@/lib/slack", () => ({ notifySlackIfNeeded: vi.fn().mockResolvedValue(undefined) }))
const mockedAuth = vi.mocked(auth)
const as = (id: string, role: string) =>
  mockedAuth.mockResolvedValue({ user: { id, email: `${id}@example.com`, name: id, role } } as never)
const ctx = (id: string) => ({ params: Promise.resolve({ id }) })
const json = (url: string, method: string, body?: unknown, headers: Record<string, string> = {}) =>
  new NextRequest(`http://localhost${url}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) })

let teamA: string, teamB: string
let assetA: string, assetB: string, assetFree: string
let alertA: string, alertB: string

async function makeAsset(name: string, teamId: string | null) {
  const asset = await prisma.asset.create({ data: { name, hostname: name, osId: "u", osVersionId: "1", osName: "u", teamId } })
  const alert = await prisma.alert.create({
    data: { assetId: asset.id, packageName: "p", packageVersion: "1", ecosystem: "npm", externalId: `CVE-${name}`, sources: ["osv"] },
  })
  return { asset: asset.id, alert: alert.id }
}

describe("team-based write control", () => {
  beforeEach(async () => {
    await resetDb()
    for (const [id, role] of [["opA", "operator"], ["opB", "operator"], ["adm", "admin"], ["view", "viewer"]]) {
      await prisma.user.create({ data: { id, email: `${id}@example.com`, password: "x", role } })
    }
    teamA = (await prisma.team.create({ data: { name: "A", members: { create: [{ userId: "opA" }] } } })).id
    teamB = (await prisma.team.create({ data: { name: "B", members: { create: [{ userId: "opB" }] } } })).id
    ;({ asset: assetA, alert: alertA } = await makeAsset("a", teamA))
    ;({ asset: assetB, alert: alertB } = await makeAsset("b", teamB))
    ;({ asset: assetFree } = await makeAsset("free", null))
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  const rename = (id: string) => patchAsset(json(`/api/assets/${id}`, "PATCH", { name: "renamed" }), ctx(id))

  it("lets an operator change the assets of their team and those with no team, not another team's", async () => {
    as("opA", "operator")
    expect((await rename(assetA)).status).toBe(200)
    expect((await rename(assetFree)).status).toBe(200)
    const refused = await rename(assetB)
    expect(refused.status).toBe(403)
    expect((await refused.json()).error).toBe("Forbidden: this asset belongs to team B, which you are not in")
    expect((await prisma.asset.findUniqueOrThrow({ where: { id: assetB } })).name).toBe("b")
    expect((await deleteAsset(json("/api/x", "DELETE"), ctx(assetB))).status).toBe(403)
    expect(await prisma.asset.count({ where: { id: assetB } })).toBe(1)
    const log = await prisma.auditLog.findFirstOrThrow({ where: { action: "access_denied", target: "assets.update" } })
    expect(log.userEmail).toBe("opA@example.com")
  })

  it("lets an admin change any asset, and refuses a viewer every one", async () => {
    as("adm", "admin")
    expect((await rename(assetB)).status).toBe(200)
    as("view", "viewer")
    expect((await rename(assetFree)).status).toBe(403)
  })

  it("applies to alerts: one alert, and a bulk change that is all or nothing", async () => {
    as("opA", "operator")
    expect((await patchAlert(json("/api/alerts/x", "PATCH", { status: "in_progress" }), ctx(alertA))).status).toBe(200)
    expect((await patchAlert(json("/api/alerts/x", "PATCH", { status: "in_progress" }), ctx(alertB))).status).toBe(403)
    const res = await bulk(json("/api/alerts/bulk", "POST", { status: "in_progress", ids: [alertA, alertB] }))
    expect(res.status).toBe(403)
    expect(await res.json()).toEqual({
      error: "Forbidden: 1 of the 2 alerts are on assets of a team you are not in (B). Nothing was changed.",
      blocked: { count: 1, teams: ["B"] },
    })
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: alertB } })).status).toBe("open")
    expect((await bulk(json("/api/alerts/bulk", "POST", { status: "in_progress", ids: [alertA] }))).status).toBe(200)
  })

  it("leaves the Tags page to an admin: an operator tags their own assets on the asset page only", async () => {
    const tag = await prisma.tag.create({ data: { name: "t", type: "asset" } })
    as("opA", "operator")
    expect((await tagAssets(json("/x", "POST", { action: "add", assetIds: [assetA] }), ctx(tag.id))).status).toBe(403)
    expect((await createTag(json("/api/tags", "POST", { name: "new", type: "asset" }))).status).toBe(403)
    expect((await assetTags(json("/x", "POST", { add: [tag.id] }), ctx(assetA))).status).toBe(204)
    expect((await assetTags(json("/x", "POST", { add: [tag.id] }), ctx(assetB))).status).toBe(403)
    as("adm", "admin")
    expect((await tagAssets(json("/x", "POST", { action: "add", assetIds: [assetB] }), ctx(tag.id))).status).toBe(204)
  })

  it("lets a person create an asset in one of their teams, or in none; an admin in any", async () => {
    const manual = (hostname: string, teamId?: string | null) => importAsset(json("/api/assets", "POST", { hostname, teamId }))
    const teamOf = async (hostname: string) => (await prisma.asset.findFirstOrThrow({ where: { hostname } })).teamId
    as("opA", "operator")
    expect((await manual("m1", teamA)).status).toBe(201)
    expect(await teamOf("m1")).toBe(teamA)
    expect((await manual("m2")).status).toBe(201)
    expect(await teamOf("m2")).toBeNull()
    expect((await manual("m3", teamB)).status).toBe(403)
    expect((await manual("m4", "unknown")).status).toBe(400)
    expect(await prisma.asset.count({ where: { hostname: { in: ["m3", "m4"] } } })).toBe(0)
    const csv = await importCsv(json("/x", "POST", {
      rows: [{ name: "fw", hostname: "fw", asset_type: "host", vendor: "fortinet", product: "FortiOS", version: "7.2.0", tags: "" }],
      commit: true, teamId: teamA,
    }))
    expect(csv.status).toBe(200)
    expect(await teamOf("fw")).toBe(teamA)
    as("adm", "admin")
    expect((await manual("m5", teamB)).status).toBe(201)
    expect(await teamOf("m5")).toBe(teamB)
  })

  describe("an API token with a team", () => {
    const sbom = (host: string) => ({
      bomFormat: "CycloneDX",
      metadata: { component: { "bom-ref": "root", type: "container", name: host } },
      components: [{ "bom-ref": "l", type: "library", name: "lodash", version: "4.17.20", purl: "pkg:npm/lodash@4.17.20" }],
    })
    async function token(teamId: string | null) {
      const t = generateApiToken()
      await prisma.apiToken.create({
        data: { name: "ci", tokenHash: hashApiToken(t), prefix: t.slice(0, 8), scopes: ["import", "scan"], teamId, expiresAt: new Date(Date.now() + 86_400_000) },
      })
      return { authorization: `Bearer ${t}` }
    }

    it("imports new assets into its team, updates its team's and unassigned assets, and refuses another team's", async () => {
      const headers = await token(teamA)
      expect((await importAsset(json("/api/assets", "POST", sbom("fresh"), headers))).status).toBe(201)
      expect((await prisma.asset.findFirstOrThrow({ where: { hostname: "fresh" } })).teamId).toBe(teamA)
      expect((await importAsset(json("/api/assets", "POST", sbom("a"), headers))).status).toBe(200)
      expect((await importAsset(json("/api/assets", "POST", sbom("free"), headers))).status).toBe(200)
      expect((await importAsset(json("/api/assets", "POST", sbom("b"), headers))).status).toBe(403)
      expect(await prisma.package.count({ where: { assetId: assetB } })).toBe(0)
    })

    it("creates in its own team whatever the request names", async () => {
      const headers = await token(teamA)
      expect((await importAsset(json("/api/assets", "POST", { inventory: undefined, ...sbom("picked"), teamId: teamB }, headers))).status).toBe(201)
      expect((await prisma.asset.findFirstOrThrow({ where: { hostname: "picked" } })).teamId).toBe(teamA)
    })

    it("scans only its team's assets, and a token with no team scans any", async () => {
      const mine = await token(teamA)
      expect((await scan(json("/x", "POST", undefined, mine), ctx(assetB))).status).toBe(403)
      expect((await scan(json("/x", "POST", undefined, mine), ctx(assetA))).status).toBe(200)
      const any = await token(null)
      expect((await scan(json("/x", "POST", undefined, any), ctx(assetB))).status).toBe(200)
    })

    it("keeps its team from being deleted while it works; a dead one loses its team, marked", async () => {
      as("adm", "admin")
      await token(teamA)
      const refused = await deleteTeam(json("/x", "DELETE"), ctx(teamA))
      expect(refused.status).toBe(409)
      expect((await refused.json()).tokens).toEqual(["ci"])
      expect(await prisma.team.count({ where: { id: teamA } })).toBe(1)
      await prisma.apiToken.updateMany({ data: { revokedAt: new Date() } })
      expect((await deleteTeam(json("/x", "DELETE"), ctx(teamA))).status).toBe(200)
      expect(await prisma.apiToken.findFirstOrThrow()).toMatchObject({ teamId: null, teamRemoved: true })
    })
  })
})

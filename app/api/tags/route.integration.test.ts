import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { POST as create } from "./route"
import { PATCH as update, DELETE as remove } from "./[id]/route"
import { POST as tagAssets } from "./[id]/assets/route"
import { POST as tagPackages } from "./[id]/packages/route"
import { POST as assetTags } from "../assets/[id]/tags/route"

vi.mock("@/lib/auth", () => ({
  auth: vi.fn().mockResolvedValue({ user: { id: "u1", email: "op@example.com", name: "Op", role: "operator" } }),
}))

const req = (method: string, body?: unknown) =>
  new NextRequest("http://localhost/api/tags", { method, body: body === undefined ? undefined : JSON.stringify(body) })
const ctx = (id: string) => ({ params: Promise.resolve({ id }) })

describe("/api/tags", () => {
  beforeEach(async () => {
    await resetDb()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  const asset = (name: string) => prisma.asset.create({ data: { name, hostname: name, osId: "u", osVersionId: "1", osName: "u" } })
  const assetTagIds = async (assetId: string) => (await prisma.assetTag.findMany({ where: { assetId } })).map((t) => t.tagId).sort()

  it("creates a tag, and refuses one with no name, an unknown type, or a name in use", async () => {
    const res = await create(req("POST", { name: "prod", type: "asset", color: "#f00" }))
    expect(res.status).toBe(201)
    expect(await res.json()).toMatchObject({ name: "prod", type: "asset", color: "#f00", description: null, isDefault: false })
    expect((await create(req("POST", { type: "asset" }))).status).toBe(400)
    expect((await create(req("POST", { name: "x", type: "host" }))).status).toBe(400)
    expect((await create(req("POST", { name: "prod", type: "package" }))).status).toBe(409)
    expect(await prisma.tag.count()).toBe(1)
  })

  it("renames and recolours a tag, and refuses a name in use, a default tag, or none", async () => {
    const tag = await prisma.tag.create({ data: { name: "prod", type: "asset" } })
    await prisma.tag.create({ data: { name: "dev", type: "asset" } })
    const builtIn = await prisma.tag.create({ data: { name: "internet-facing", type: "asset", isDefault: true } })

    expect((await update(req("PATCH", { name: "production", color: "#0f0" }), ctx(tag.id))).status).toBe(200)
    expect(await prisma.tag.findUniqueOrThrow({ where: { id: tag.id } })).toMatchObject({ name: "production", color: "#0f0" })
    expect((await update(req("PATCH", { name: "dev" }), ctx(tag.id))).status).toBe(409)
    expect((await update(req("PATCH", { name: "x" }), ctx(builtIn.id))).status).toBe(403)
    expect((await update(req("PATCH", { name: "x" }), ctx("missing"))).status).toBe(404)
  })

  it("deletes a tag and takes it off every asset, but never a default tag", async () => {
    const a = await asset("a")
    const tag = await prisma.tag.create({ data: { name: "prod", type: "asset", assetTags: { create: [{ assetId: a.id }] } } })
    const builtIn = await prisma.tag.create({ data: { name: "internet-facing", type: "asset", isDefault: true } })

    expect((await remove(req("DELETE"), ctx(tag.id))).status).toBe(204)
    expect(await prisma.assetTag.count()).toBe(0)
    expect(await prisma.asset.count()).toBe(1)
    expect((await remove(req("DELETE"), ctx(builtIn.id))).status).toBe(403)
    expect((await remove(req("DELETE"), ctx("missing"))).status).toBe(404)
  })

  it("puts several assets under a tag and takes them off, adding one twice being no change", async () => {
    const [a, b] = [await asset("a"), await asset("b")]
    const tag = await prisma.tag.create({ data: { name: "prod", type: "asset" } })

    expect((await tagAssets(req("POST", { action: "add", assetIds: [a.id, b.id] }), ctx(tag.id))).status).toBe(204)
    expect((await tagAssets(req("POST", { action: "add", assetId: a.id }), ctx(tag.id))).status).toBe(204)
    expect(await prisma.assetTag.count({ where: { tagId: tag.id } })).toBe(2)
    expect((await tagAssets(req("POST", { action: "remove", assetIds: [a.id] }), ctx(tag.id))).status).toBe(204)
    expect(await assetTagIds(b.id)).toEqual([tag.id])
    expect(await assetTagIds(a.id)).toEqual([])

    expect((await tagAssets(req("POST", { action: "add", assetIds: [] }), ctx(tag.id))).status).toBe(400)
    expect((await tagAssets(req("POST", { action: "move", assetIds: [a.id] }), ctx(tag.id))).status).toBe(400)
  })

  it("refuses, with nothing changed, an unknown tag or asset, and a tag of the other kind", async () => {
    const a = await asset("a")
    const assetTag = await prisma.tag.create({ data: { name: "prod", type: "asset" } })
    const packageTag = await prisma.tag.create({ data: { name: "crypto", type: "package" } })

    expect((await tagAssets(req("POST", { action: "add", assetIds: [a.id] }), ctx("missing"))).status).toBe(404)
    expect((await tagAssets(req("POST", { action: "add", assetIds: [a.id, "missing"] }), ctx(assetTag.id))).status).toBe(400)
    expect((await tagAssets(req("POST", { action: "add", assetIds: [a.id] }), ctx(packageTag.id))).status).toBe(400)
    expect((await tagPackages(req("POST", { action: "add", packageNames: ["openssl"] }), ctx("missing"))).status).toBe(404)
    expect((await tagPackages(req("POST", { action: "add", packageNames: ["openssl"] }), ctx(assetTag.id))).status).toBe(400)
    expect(await prisma.assetTag.count()).toBe(0)
    expect(await prisma.packageTag.count()).toBe(0)
    // Taking an asset off a tag it never had is no error.
    expect((await tagAssets(req("POST", { action: "remove", assetIds: [a.id, "missing"] }), ctx(assetTag.id))).status).toBe(204)
  })

  it("puts package names under a tag and takes them off", async () => {
    const tag = await prisma.tag.create({ data: { name: "crypto", type: "package" } })
    expect((await tagPackages(req("POST", { action: "add", packageNames: ["openssl", "libssl3"] }), ctx(tag.id))).status).toBe(204)
    expect((await tagPackages(req("POST", { action: "add", packageName: "openssl" }), ctx(tag.id))).status).toBe(204)
    expect((await tagPackages(req("POST", { action: "remove", packageNames: ["libssl3"] }), ctx(tag.id))).status).toBe(204)
    expect((await prisma.packageTag.findMany({ where: { tagId: tag.id } })).map((t) => t.packageName)).toEqual(["openssl"])
    expect((await tagPackages(req("POST", { action: "add" }), ctx(tag.id))).status).toBe(400)
  })

  it("adds and removes an asset's tags from its page, asset tags only", async () => {
    const a = await asset("a")
    const [prod, dev, legacy] = await Promise.all(["prod", "dev", "legacy"].map((name) => prisma.tag.create({ data: { name, type: "asset" } })))
    const crypto = await prisma.tag.create({ data: { name: "crypto", type: "package" } })
    await prisma.assetTag.create({ data: { assetId: a.id, tagId: legacy.id } })
    const post = (body: unknown, id = a.id) => assetTags(req("POST", body), ctx(id))

    // Only what changes is sent, so a tag added elsewhere meanwhile is kept.
    expect((await post({ add: [prod.id, dev.id], remove: [legacy.id] })).status).toBe(204)
    expect(await assetTagIds(a.id)).toEqual([prod.id, dev.id].sort())
    expect((await post({ add: [crypto.id] })).status).toBe(400)
    expect((await post({ add: ["missing"] })).status).toBe(400)
    expect((await post({ add: "prod" })).status).toBe(400)
    expect((await post({ add: [prod.id] }, "missing")).status).toBe(404)
    expect(await assetTagIds(a.id)).toEqual([prod.id, dev.id].sort())
  })
})

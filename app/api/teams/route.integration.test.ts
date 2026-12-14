import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { GET, POST } from "./route"
import { PATCH, DELETE } from "./[id]/route"
import { PATCH as patchAsset } from "../assets/[id]/route"

vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
import { auth } from "@/lib/auth"
const mockedAuth = vi.mocked(auth)
const as = (role: string) => mockedAuth.mockResolvedValue({ user: { id: "admin-1", email: "admin@example.com", name: "A", role } } as never)

const req = (method: string, body?: unknown) =>
  new NextRequest("http://localhost/api/teams", { method, body: body === undefined ? undefined : JSON.stringify(body) })
const ctx = (id: string) => ({ params: Promise.resolve({ id }) })

async function user(email: string) {
  return prisma.user.create({ data: { email, password: "x" } })
}

describe("/api/teams", () => {
  beforeEach(async () => {
    await resetDb()
    as("admin")
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("creates a team with its members, and lists it with the counts", async () => {
    const [a, b] = [await user("a@example.com"), await user("b@example.com")]
    const res = await POST(req("POST", { name: "  Infrastructure ", description: "Servers", memberIds: [a.id, b.id, a.id] }))
    expect(res.status).toBe(201)
    const listed = await (await GET()).json()
    expect(listed).toEqual([expect.objectContaining({ name: "Infrastructure", description: "Servers", memberCount: 2, assetCount: 0, memberIds: expect.arrayContaining([a.id, b.id]) })])
    const log = await prisma.auditLog.findFirstOrThrow({ where: { action: "team_created" } })
    expect(log.target).toBe("Infrastructure")
  })

  it("refuses a duplicate or empty name, a name too long, and a member who is not a user", async () => {
    expect((await POST(req("POST", { name: "Web" }))).status).toBe(201)
    expect((await POST(req("POST", { name: "Web" }))).status).toBe(409)
    expect((await POST(req("POST", { name: "   " }))).status).toBe(400)
    expect((await POST(req("POST", { name: "x".repeat(61) }))).status).toBe(400)
    expect((await POST(req("POST", { name: "Ghosts", memberIds: ["nobody"] }))).status).toBe(400)
    expect(await prisma.team.count()).toBe(1)
  })

  it("replaces the members, and renames", async () => {
    const [a, b, c] = [await user("a@example.com"), await user("b@example.com"), await user("c@example.com")]
    const team = await prisma.team.create({ data: { name: "Web", members: { create: [{ userId: a.id }, { userId: b.id }] } } })
    expect((await PATCH(req("PATCH", { name: "Frontend", memberIds: [b.id, c.id] }), ctx(team.id))).status).toBe(200)
    const members = await prisma.teamMember.findMany({ where: { teamId: team.id } })
    expect(members.map((m) => m.userId).sort()).toEqual([b.id, c.id].sort())
    expect((await prisma.team.findUniqueOrThrow({ where: { id: team.id } })).name).toBe("Frontend")
    expect((await PATCH(req("PATCH", { name: "Frontend" }), ctx("missing"))).status).toBe(404)
  })

  it("deletes a team and leaves its assets, unassigned", async () => {
    const team = await prisma.team.create({ data: { name: "Web" } })
    const asset = await prisma.asset.create({ data: { name: "h", hostname: "h", osId: "x", osVersionId: "1", osName: "X", teamId: team.id } })
    expect((await DELETE(req("DELETE"), ctx(team.id))).status).toBe(200)
    expect((await prisma.asset.findUniqueOrThrow({ where: { id: asset.id } })).teamId).toBeNull()
    const log = await prisma.auditLog.findFirstOrThrow({ where: { action: "team_deleted" } })
    expect(log.detail).toContain("1")
  })

  it("lets everyone list the teams but names the members to an admin only, and changes only by an admin", async () => {
    const team = await prisma.team.create({ data: { name: "Web", members: { create: [{ userId: (await user("a@example.com")).id }] } } })
    for (const role of ["operator", "viewer"]) {
      as(role)
      const listed = await (await GET()).json()
      expect(listed[0]).toMatchObject({ name: "Web", memberCount: 1 })
      expect(listed[0].memberIds).toBeUndefined()
      expect((await POST(req("POST", { name: "New" }))).status, role).toBe(403)
      expect((await PATCH(req("PATCH", { name: "X" }), ctx(team.id))).status, role).toBe(403)
      expect((await DELETE(req("DELETE"), ctx(team.id))).status, role).toBe(403)
    }
    expect(await prisma.team.count()).toBe(1)
  })

  it("lets only an admin assign an asset to a team, and unassign it", async () => {
    const team = await prisma.team.create({ data: { name: "Web" } })
    const asset = await prisma.asset.create({ data: { name: "h", hostname: "h", osId: "x", osVersionId: "1", osName: "X" } })
    const patch = (body: unknown) => patchAsset(new NextRequest("http://localhost/api/assets/x", { method: "PATCH", body: JSON.stringify(body) }), ctx(asset.id))

    as("operator")
    expect((await patch({ teamId: team.id })).status).toBe(403)
    // An operator can still rename.
    expect((await patch({ name: "renamed" })).status).toBe(200)

    as("admin")
    expect((await patch({ teamId: "unknown" })).status).toBe(400)
    expect((await patch({ teamId: team.id })).status).toBe(200)
    expect((await prisma.asset.findUniqueOrThrow({ where: { id: asset.id } })).teamId).toBe(team.id)
    expect((await patch({ teamId: null })).status).toBe(200)
    expect((await prisma.asset.findUniqueOrThrow({ where: { id: asset.id } })).teamId).toBeNull()
  })
})

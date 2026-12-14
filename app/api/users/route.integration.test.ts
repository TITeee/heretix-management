import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { POST } from "./route"
import { PATCH, DELETE } from "./[id]/route"
import { auth } from "@/lib/auth"

vi.mock("@/lib/auth", () => ({
  auth: vi.fn().mockResolvedValue({ user: { id: "admin-1", email: "admin@example.com", name: "Admin", role: "admin" } }),
}))

const create = (body: unknown) =>
  POST(new NextRequest("http://localhost/api/users", { method: "POST", body: JSON.stringify(body) }))
const mockedAuth = vi.mocked(auth)
const remove = (id: string) =>
  DELETE(new NextRequest(`http://localhost/api/users/${id}`, { method: "DELETE" }), { params: Promise.resolve({ id }) })
const update = (id: string, body: unknown) =>
  PATCH(new NextRequest(`http://localhost/api/users/${id}`, { method: "PATCH", body: JSON.stringify(body) }), { params: Promise.resolve({ id }) })

describe("/api/users", () => {
  beforeEach(async () => {
    await resetDb()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("refuses a password shorter than 12 characters, or one bcrypt would cut", async () => {
    const short = await create({ email: "u@example.com", password: "short-pass" })
    expect(short.status).toBe(400)
    expect((await short.json()).error).toMatch(/at least 12/)
    expect((await create({ email: "u@example.com", password: "a".repeat(73) })).status).toBe(400)
    expect(await prisma.user.count()).toBe(0)

    const ok = await create({ email: "u@example.com", password: "long-enough-pass" })
    expect(ok.status).toBe(201)
    expect((await ok.json()).role).toBe("operator")
  })

  it("applies the rule to a password change, and signs the user out of every session", async () => {
    const user = await prisma.user.create({ data: { email: "u@example.com", password: "x" } })
    expect((await update(user.id, { password: "short" })).status).toBe(400)
    expect((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).sessionVersion).toBe(0)

    expect((await update(user.id, { password: "a-new-long-password" })).status).toBe(200)
    expect((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).sessionVersion).toBe(1)
    const log = await prisma.auditLog.findFirstOrThrow({ where: { target: "u@example.com" } })
    expect(log.action).toBe("user_password_reset")
  })

  it("leaves the sessions alone when only the name changes", async () => {
    const user = await prisma.user.create({ data: { email: "u@example.com", password: "x" } })
    expect((await update(user.id, { name: "New" })).status).toBe(200)
    expect((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).sessionVersion).toBe(0)
  })

  it("refuses an unknown role, a change of the admin's own role, and an email another user has", async () => {
    const user = await prisma.user.create({ data: { email: "u@example.com", password: "x" } })
    await prisma.user.create({ data: { id: "admin-1", email: "admin@example.com", password: "x", role: "admin" } })
    await prisma.user.create({ data: { email: "taken@example.com", password: "x" } })

    expect((await update(user.id, { role: "root" })).status).toBe(400)
    const own = await update("admin-1", { role: "operator" })
    expect(own.status).toBe(400)
    expect((await own.json()).error).toBe("Cannot change your own role")
    // Saving the role the admin already has is no change, and goes through.
    expect((await update("admin-1", { role: "admin", name: "Me" })).status).toBe(200)
    expect((await update(user.id, { email: "taken@example.com" })).status).toBe(409)
    // Keeping one's own email is not a clash.
    expect((await update(user.id, { email: "u@example.com", role: "admin" })).status).toBe(200)

    expect(await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).toMatchObject({ email: "u@example.com", role: "admin" })
    const log = await prisma.auditLog.findFirstOrThrow({ where: { action: "user_updated", target: "u@example.com" } })
    expect(log.detail).toBe("email, role")
  })

  it("deletes another user, records it, and refuses to delete the admin themself", async () => {
    const user = await prisma.user.create({ data: { email: "u@example.com", password: "x" } })
    const self = await remove("admin-1")
    expect(self.status).toBe(400)
    expect((await self.json()).error).toBe("Cannot delete yourself")

    expect((await remove(user.id)).status).toBe(200)
    expect(await prisma.user.count({ where: { id: user.id } })).toBe(0)
    const log = await prisma.auditLog.findFirstOrThrow({ where: { action: "user_deleted" } })
    expect(log).toMatchObject({ target: "u@example.com", userEmail: "admin@example.com" })
  })

  it("lets only a signed-in admin change or delete users", async () => {
    const user = await prisma.user.create({ data: { email: "u@example.com", password: "x" } })
    mockedAuth.mockResolvedValueOnce({ user: { id: "op-1", email: "op@example.com", name: "Op", role: "operator" } } as never)
    expect((await update(user.id, { name: "X" })).status).toBe(403)
    mockedAuth.mockResolvedValueOnce({ user: { id: "op-1", email: "op@example.com", name: "Op", role: "operator" } } as never)
    expect((await remove(user.id)).status).toBe(403)
    mockedAuth.mockResolvedValueOnce(null as never)
    expect((await update(user.id, { name: "X" })).status).toBe(401)
    mockedAuth.mockResolvedValueOnce(null as never)
    expect((await remove(user.id)).status).toBe(401)
    expect(await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).toMatchObject({ name: null })
  })
})

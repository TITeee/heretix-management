import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"

const session = { user: { id: "u1", email: "viewer@example.com", name: "Viewer", role: "viewer" } }
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
import { auth } from "@/lib/auth"
const mockedAuth = vi.mocked(auth)

// Every route that changes something and is open to more than admins: a viewer is refused by
// each, before it reads the request.
const WRITE_ROUTES: Array<[path: string, method: string]> = [
  ["./alerts/[id]/route", "PATCH"],
  ["./alerts/[id]/chat/route", "POST"],
  ["./alerts/[id]/chat/route", "DELETE"],
  ["./alerts/bulk/route", "POST"],
  ["./alerts/refresh/route", "POST"],
  ["./assets/route", "POST"],
  ["./assets/import-csv/route", "POST"],
  ["./assets/scan-all/route", "POST"],
  ["./assets/[id]/route", "PATCH"],
  ["./assets/[id]/route", "DELETE"],
  ["./assets/[id]/scan/route", "POST"],
  ["./assets/[id]/tags/route", "POST"],
  ["./assets/[id]/packages/route", "POST"],
  ["./assets/[id]/packages/[pkgId]/route", "PATCH"],
  ["./assets/[id]/packages/[pkgId]/route", "DELETE"],
  ["./assets/[id]/remediation/accept/route", "POST"],
  ["./tags/route", "POST"],
  ["./tags/[id]/route", "PATCH"],
  ["./tags/[id]/route", "DELETE"],
  ["./tags/[id]/assets/route", "POST"],
  ["./tags/[id]/packages/route", "POST"],
  ["./vex/import/route", "POST"],
]

async function call(path: string, method: string) {
  const mod = await import(/* @vite-ignore */ path)
  const req = new NextRequest("http://localhost/api/x", { method, body: method === "DELETE" ? undefined : "{}" })
  return mod[method](req, { params: Promise.resolve({ id: "x", pkgId: "y" }) })
}

describe("the Viewer role", () => {
  beforeEach(async () => {
    await resetDb()
    mockedAuth.mockResolvedValue(session as never)
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it.each(WRITE_ROUTES)("is refused by %s %s, and the refusal is in the audit log", async (path, method) => {
    const res = await call(path, method)
    expect(res.status).toBe(403)
    const log = await prisma.auditLog.findFirst({ where: { action: "access_denied" }, orderBy: { createdAt: "desc" } })
    expect(log).toMatchObject({ userEmail: "viewer@example.com", detail: "role: viewer" })
  })

  it("is not refused for reading", async () => {
    const { GET } = await import("./alerts/route")
    const res = await GET(new NextRequest("http://localhost/api/alerts"))
    expect(res.status).toBe(200)
  })

  it("lets an operator and an admin through the same gate", async () => {
    for (const role of ["operator", "admin"]) {
      mockedAuth.mockResolvedValue({ user: { ...session.user, role } } as never)
      // An invalid status: the request is judged (400), not refused (403).
      const { POST } = await import("./alerts/bulk/route")
      const res = await POST(new NextRequest("http://localhost/api/alerts/bulk", { method: "POST", body: JSON.stringify({ status: "nope", ids: [] }) }))
      expect(res.status, role).toBe(400)
    }
  })

  it("refuses an unknown role as well", async () => {
    mockedAuth.mockResolvedValue({ user: { ...session.user, role: "something" } } as never)
    const res = await call("./alerts/bulk/route", "POST")
    expect(res.status).toBe(403)
  })
})

import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { auth } from "@/lib/auth"
import { DEFAULT_SLA_CONFIG } from "@/lib/sla"
import { GET, POST } from "./route"
import { POST as recalculate } from "./recalculate/route"

vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
const mockedAuth = vi.mocked(auth)
const as = (role: string) => mockedAuth.mockResolvedValue({ user: { id: "u1", email: "u@example.com", name: "U", role } } as never)
const req = (method: string, body?: unknown) =>
  new NextRequest("http://localhost/api/settings/sla", { method, body: body === undefined ? undefined : JSON.stringify(body) })
const HOUR = 60 * 60 * 1000

describe("/api/settings/sla", () => {
  beforeEach(async () => {
    await resetDb()
    as("admin")
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("reads the defaults until a setting is saved, then the saved one", async () => {
    expect(await (await GET(req("GET"))).json()).toEqual(DEFAULT_SLA_CONFIG)
    expect((await POST(req("POST", { slaCriticalHours: 48 }))).status).toBe(200)
    expect(await (await GET(req("GET"))).json()).toEqual({ ...DEFAULT_SLA_CONFIG, slaCriticalHours: 48 })
  })

  it("keeps each period at 1 or more and the on-time target between 1 and 100", async () => {
    const res = await POST(req("POST", { slaCriticalHours: 0, slaHighHours: -5, slaMediumDays: 0, slaLowDays: 0, kevSlaHours: 0, onTimeTargetPercent: 150 }))
    expect(await res.json()).toMatchObject({ slaCriticalHours: 1, slaHighHours: 1, slaMediumDays: 1, slaLowDays: 1, kevSlaHours: 1, onTimeTargetPercent: 100 })
    expect((await (await POST(req("POST", { onTimeTargetPercent: 0 }))).json()).onTimeTargetPercent).toBe(1)
  })

  it("lets only an admin save or recalculate", async () => {
    for (const role of ["operator", "viewer"]) {
      as(role)
      expect((await POST(req("POST", { slaCriticalHours: 48 }))).status, role).toBe(403)
      expect((await recalculate(req("POST"))).status, role).toBe(403)
    }
    mockedAuth.mockResolvedValue(null as never)
    expect((await POST(req("POST", { slaCriticalHours: 48 }))).status).toBe(401)
    expect((await recalculate(req("POST"))).status).toBe(401)
    expect(await prisma.setting.count()).toBe(0)
  })

  it("refuses a value that is not a number, and saves nothing (a null KEV period would be due at once)", async () => {
    for (const body of [{ kevSlaHours: "abc" }, { slaCriticalHours: "12" }, { slaLowDays: null }, { onTimeTargetPercent: true }, { slaEnabled: "yes" }]) {
      const res = await POST(req("POST", body))
      expect(res.status, JSON.stringify(body)).toBe(400)
    }
    expect(await prisma.setting.count()).toBe(0)
    expect(await prisma.auditLog.count()).toBe(0)
  })

  it("records a saved setting and a recalculation in the audit log, with what changed", async () => {
    await POST(req("POST", { slaCriticalHours: 48, kevSlaHours: 6 }))
    await POST(req("POST", { slaCriticalHours: 48 }))
    const logs = await prisma.auditLog.findMany({ where: { action: "sla_updated" }, orderBy: { createdAt: "asc" } })
    expect(logs.map((l) => l.detail)).toEqual(["slaCriticalHours: 24 -> 48", "no change"])
    expect(logs[0]).toMatchObject({ userEmail: "u@example.com" })
    await recalculate(req("POST"))
    expect((await prisma.auditLog.findFirstOrThrow({ where: { action: "sla_recalculated" } })).detail).toBe("alerts: 0")
  })

  it("recalculates the due dates of open and in-progress alerts from the saved setting, and leaves the closed ones", async () => {
    const asset = await prisma.asset.create({ data: { name: "h", hostname: "h", osId: "u", osVersionId: "1", osName: "u" } })
    const detectedAt = new Date("2026-12-01T00:00:00Z")
    const old = new Date("2030-01-01T00:00:00Z")
    const mk = (externalId: string, status: string, extra: object = {}) =>
      prisma.alert.create({ data: { assetId: asset.id, packageName: "p", packageVersion: "1", ecosystem: "npm", externalId, sources: ["osv"], status, detectedAt, dueDate: old, severity: "CRITICAL", cvssScore: 9.8, ...extra } })
    const open = await mk("CVE-1", "open")
    const working = await mk("CVE-2", "in_progress", { isKev: true })
    const done = await mk("CVE-3", "resolved")
    await POST(req("POST", { slaCriticalHours: 48, kevSlaHours: 12 }))

    expect(await (await recalculate(req("POST"))).json()).toEqual({ updated: 2, total: 2 })
    const due = async (id: string) => (await prisma.alert.findUniqueOrThrow({ where: { id } })).dueDate
    expect(await due(open.id)).toEqual(new Date(detectedAt.getTime() + 48 * HOUR))
    expect(await due(working.id)).toEqual(new Date(detectedAt.getTime() + 12 * HOUR))
    expect(await due(done.id)).toEqual(old)
  })
})

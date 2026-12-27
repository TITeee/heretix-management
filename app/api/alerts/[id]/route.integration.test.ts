import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import type { Prisma } from "@prisma/client"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { auth } from "@/lib/auth"
import { PATCH } from "./route"

vi.mock("@/lib/auth", () => ({
  auth: vi.fn().mockResolvedValue({ user: { id: "u1", email: "test@example.com", name: "Test User", role: "admin" } }),
}))

const mockedAuth = auth as unknown as ReturnType<typeof vi.fn>

function patchRequest(body: unknown) {
  return new NextRequest("http://localhost/api/alerts/a1", {
    method: "PATCH",
    body: JSON.stringify(body),
  })
}

function patch(id: string, body: unknown) {
  return PATCH(patchRequest(body), { params: Promise.resolve({ id }) })
}

async function createAlert(overrides: Partial<Prisma.AlertUncheckedCreateInput> = {}) {
  const asset = await prisma.asset.create({
    data: { name: "host-1", hostname: "host-1", osId: "ubuntu", osVersionId: "22.04", osName: "Ubuntu 22.04" },
  })
  return prisma.alert.create({
    data: {
      assetId: asset.id,
      packageName: "lodash",
      packageVersion: "4.17.20",
      ecosystem: "npm",
      externalId: "CVE-2026-1111",
      sources: ["osv"],
      status: "open",
      ...overrides,
    },
  })
}

describe("PATCH /api/alerts/[id]", () => {
  beforeEach(async () => {
    await resetDb()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("rejects an unauthenticated request", async () => {
    mockedAuth.mockResolvedValueOnce(null)
    const res = await patch("missing-id", { status: "resolved" })
    expect(res.status).toBe(401)
  })

  it.each(["closed", "OPEN", "", null, 1, ["open"]])("rejects the unknown status %j and changes nothing", async (status) => {
    const alert = await createAlert({ status: "ignored", ignoreReason: "accepted_risk" })
    const res = await patch(alert.id, { status, notes: "memo" })
    expect(res.status).toBe(400)
    expect((await res.json()).error).toBe("status must be one of open, in_progress, resolved, ignored")

    expect(await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).toEqual(alert)
    expect(await prisma.alertEvent.count({ where: { alertId: alert.id } })).toBe(0)
  })

  it.each([
    ["ignoreReason", "wont_fix"], ["ignoreReason", "toString"], ["ignoreReason", ["accepted_risk"]],
    ["vexJustification", "because"], ["vexJustification", "constructor"], ["vexJustification", 1],
  ])("rejects the unknown %s %j and changes nothing", async (field, value) => {
    const alert = await createAlert({ status: "ignored", ignoreReason: "not_affected", vexJustification: "code_not_present" })
    const res = await patch(alert.id, { [field]: value })
    expect(res.status).toBe(400)
    expect((await res.json()).error).toContain(`${field} must be one of`)
    expect(await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).toEqual(alert)
  })

  it.each([null, ""])("still clears the reason and justification sent as %j", async (value) => {
    const alert = await createAlert({ status: "open", ignoreReason: "not_affected", vexJustification: "code_not_present" })
    expect((await patch(alert.id, { ignoreReason: value, vexJustification: value })).status).toBe(200)
    expect(await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).toMatchObject({ ignoreReason: null, vexJustification: null })
  })

  it("requires an ignoreReason when setting status to ignored", async () => {
    const alert = await createAlert()
    const res = await patch(alert.id, { status: "ignored" })
    expect(res.status).toBe(400)
  })

  it("requires a justification when the ignore reason is not_affected", async () => {
    const alert = await createAlert()
    const res = await patch(alert.id, { status: "ignored", ignoreReason: "not_affected" })
    expect(res.status).toBe(400)
  })

  it("ignores with not_affected when a justification is supplied, and logs a status_changed event", async () => {
    const alert = await createAlert()
    const res = await patch(alert.id, {
      status: "ignored", ignoreReason: "not_affected", vexJustification: "code_not_present",
    })
    expect(res.status).toBe(200)

    const updated = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(updated.status).toBe("ignored")
    expect(updated.ignoreReason).toBe("not_affected")
    expect(updated.vexJustification).toBe("code_not_present")

    const events = await prisma.alertEvent.findMany({ where: { alertId: alert.id } })
    expect(events.map((e) => e.type).sort()).toEqual(["status_changed", "vex_justification_set"])
  })

  it("ignores with accepted_risk without requiring a justification", async () => {
    const alert = await createAlert()
    const res = await patch(alert.id, { status: "ignored", ignoreReason: "accepted_risk" })
    expect(res.status).toBe(200)
    const updated = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(updated.status).toBe("ignored")
    expect(updated.ignoreReason).toBe("accepted_risk")
    expect(updated.vexJustification).toBeNull()
  })

  it("clears ignoreReason and vexJustification when status leaves ignored", async () => {
    const alert = await createAlert({ status: "ignored", ignoreReason: "not_affected", vexJustification: "code_not_present" })
    await patch(alert.id, { status: "open" })
    const updated = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(updated.status).toBe("open")
    expect(updated.ignoreReason).toBeNull()
    expect(updated.vexJustification).toBeNull()
  })

  it("logs ignore_reason_changed when the reason changes while status stays ignored", async () => {
    const alert = await createAlert({ status: "ignored", ignoreReason: "not_affected", vexJustification: "code_not_present" })
    const res = await patch(alert.id, { status: "ignored", ignoreReason: "accepted_risk" })
    expect(res.status).toBe(200)

    const events = await prisma.alertEvent.findMany({ where: { alertId: alert.id } })
    expect(events.map((e) => e.type)).toEqual(["ignore_reason_changed"])
  })

  it("records a comment on the event of the change, as the bulk accept records its memo", async () => {
    const alert = await createAlert()
    await patch(alert.id, { status: "ignored", ignoreReason: "accepted_risk", comment: "  Isolated by ACL  " })
    await patch(alert.id, { status: "ignored", ignoreReason: "not_affected", vexJustification: "code_not_present", comment: "Feature disabled" })
    // Nothing changed: no event, so no comment.
    await patch(alert.id, { status: "ignored", ignoreReason: "not_affected", comment: "Again" })
    // Leaving ignored: a comment says why something is set aside, so none is recorded.
    await patch(alert.id, { status: "open", comment: "Reopened" })

    const events = await prisma.alertEvent.findMany({
      where: { alertId: alert.id, type: { in: ["status_changed", "ignore_reason_changed"] } },
      orderBy: { createdAt: "asc" },
    })
    expect(events.map((e) => [e.type, (e.data as { reason?: string }).reason ?? null])).toEqual([
      ["status_changed", "Isolated by ACL"],
      ["ignore_reason_changed", "Feature disabled"],
      ["status_changed", null],
    ])
  })

  it("keeps reopenOnFix while the no-fix acceptance stands, and drops it on a new decision", async () => {
    const accepted = { status: "ignored", ignoreReason: "accepted_risk", reopenOnFix: true }

    const resaved = await createAlert(accepted)
    await patch(resaved.id, { status: "ignored", ignoreReason: "accepted_risk", notes: "checked again" })
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: resaved.id } })).reopenOnFix).toBe(true)

    await resetDb()
    const reopened = await createAlert(accepted)
    await patch(reopened.id, { status: "open" })
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: reopened.id } })).reopenOnFix).toBe(false)

    await resetDb()
    const rejudged = await createAlert(accepted)
    await patch(rejudged.id, { status: "ignored", ignoreReason: "false_positive" })
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: rejudged.id } })).reopenOnFix).toBe(false)
  })

  it("drops the justification when the ignore reason is not not_affected", async () => {
    const alert = await createAlert()
    await patch(alert.id, {
      status: "ignored", ignoreReason: "accepted_risk", vexJustification: "should_be_dropped",
    })
    const updated = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(updated.vexJustification).toBeNull()
  })

  it("sets resolvedAt when resolving, and clears it when moving away from resolved", async () => {
    const alert = await createAlert()
    const resolved = await patch(alert.id, { status: "resolved" })
    expect(resolved.status).toBe(200)
    const afterResolve = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(afterResolve.resolvedAt).not.toBeNull()

    await patch(alert.id, { status: "open" })
    const afterReopen = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(afterReopen.resolvedAt).toBeNull()
  })

  it("logs notes_saved only when notes are non-empty after trimming", async () => {
    const alert = await createAlert()
    await patch(alert.id, { notes: "   " })
    expect(await prisma.alertEvent.count({ where: { alertId: alert.id } })).toBe(0)

    await patch(alert.id, { notes: "investigating" })
    const events = await prisma.alertEvent.findMany({ where: { alertId: alert.id } })
    expect(events.map((e) => e.type)).toEqual(["notes_saved"])
  })

  it("logs notes_saved only when the notes changed", async () => {
    const alert = await createAlert()
    const count = () => prisma.alertEvent.count({ where: { alertId: alert.id, type: "notes_saved" } })

    await patch(alert.id, { notes: "investigating" })
    expect(await count()).toBe(1)

    // Saved again unchanged, or differing only in surrounding whitespace: nothing new.
    await patch(alert.id, { notes: "investigating" })
    await patch(alert.id, { notes: "  investigating " })
    expect(await count()).toBe(1)

    // Sent along with a status change, still unchanged: nothing new.
    await patch(alert.id, { status: "in_progress", notes: "investigating" })
    expect(await count()).toBe(1)

    await patch(alert.id, { notes: "investigating, patched in 4.17.21" })
    expect(await count()).toBe(2)
  })
})

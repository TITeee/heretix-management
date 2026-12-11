import { describe, it, expect, beforeEach, afterAll } from "vitest"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { activeAlertsByAsset, activeKevByAsset, activeSeverityByAsset, activeSeverityForAssets, dashboardSummary, topPackages } from "@/lib/dashboard-data"
import type { CountUnit } from "@/lib/count-unit"
import { flows } from "@/lib/reports/history"
import { RESOLVE_REASONS } from "@/lib/scan-resolve"

const DAY = 24 * 60 * 60 * 1000

// The parts of dashboardSummary, each as the dashboard reads it.
const alertTotals = async (unit: CountUnit) => (await dashboardSummary(unit, [])).totals
const statusBreakdown = async (unit: CountUnit) => (await dashboardSummary(unit, [])).statusBreakdown
const activeSlaCounts = async (at: Date, unit: CountUnit = "binary") => (await dashboardSummary(unit, [], at)).sla
const mttrByTier = async (unit: CountUnit = "binary") => (await dashboardSummary(unit, [])).mttr
const weeklyCounts = async (field: "detectedAt" | "resolvedAt", starts: Date[], unit: CountUnit = "binary") => {
  const s = await dashboardSummary(unit, starts)
  return field === "detectedAt" ? s.openedPerWeek : s.resolvedPerWeek
}
const now = new Date("2026-11-11T12:00:00Z") // a Wednesday

let n = 0
async function alert(assetId: string, data: Record<string, unknown>) {
  return prisma.alert.create({
    data: { assetId, packageName: "p", packageVersion: "1", ecosystem: "npm", externalId: `CVE-2026-${++n}`, sources: ["osv"], ...data },
  })
}

describe("dashboard counts from the database", () => {
  let a1 = "", a2 = ""
  beforeEach(async () => {
    await resetDb()
    const tag = await prisma.tag.create({ data: { name: "Internet Facing", type: "asset" } })
    a1 = (await prisma.asset.create({ data: { name: "web", hostname: "web", osId: "x", osVersionId: "x", osName: "x", assetTags: { create: { tagId: tag.id } } } })).id
    a2 = (await prisma.asset.create({ data: { name: "", hostname: "db-host", osId: "x", osVersionId: "x", osName: "x" } })).id
  })
  afterAll(() => prisma.$disconnect())

  it("counts open alerts per tier, using the word first and the score when there is none", async () => {
    await alert(a1, { severity: "CRITICAL", cvssScore: 3.0, status: "open" })   // the word wins
    await alert(a1, { severity: "MODERATE", status: "in_progress" })            // GHSA's word for medium
    await alert(a1, { severity: null, cvssScore: 7.5, status: "open" })         // high by score
    await alert(a2, { severity: null, cvssScore: null, status: "open" })        // n/a
    await alert(a2, { severity: "LOW", status: "resolved" })                    // not open: not counted
    const { overall, byAsset } = await activeAlertsByAsset()
    expect(overall).toEqual({ critical: 1, high: 1, medium: 1, low: 0, na: 1 })
    expect(byAsset.get(a1)).toEqual({ critical: 1, high: 1, medium: 1, low: 0, na: 0 })
  })

  it("ranks assets by their open alerts, named by hostname when they have no name", async () => {
    await alert(a1, { severity: "HIGH", status: "open" })
    for (let i = 0; i < 3; i++) await alert(a2, { severity: "LOW", status: "open" })
    const { topAssets, overall } = await activeAlertsByAsset()
    expect(topAssets).toEqual([
      { name: "db-host", critical: 0, high: 0, medium: 0, low: 3, na: 0 },
      { name: "web", critical: 0, high: 1, medium: 0, low: 0, na: 0 },
    ])
    expect(overall).toEqual({ critical: 0, high: 1, medium: 0, low: 3, na: 0 })
  })

  it("counts open alerts per asset and tier for the Assets list", async () => {
    await alert(a1, { severity: "HIGH", status: "open" })
    await alert(a1, { severity: null, cvssScore: 9.5, status: "in_progress" })
    await alert(a1, { severity: "HIGH", status: "ignored" })
    await alert(a2, { severity: "LOW", status: "open" })
    const byAsset = await activeSeverityByAsset()
    expect(byAsset.get(a1)).toEqual({ critical: 1, high: 1, medium: 0, low: 0, na: 0 })
    expect(byAsset.get(a2)).toEqual({ critical: 0, high: 0, medium: 0, low: 1, na: 0 })
    expect(byAsset.size).toBe(2)
  })

  it("puts open alerts in the SLA status getSlaStatus gives", async () => {
    await alert(a1, { severity: "HIGH", status: "open", dueDate: new Date(now.getTime() - 1) })           // overdue
    await alert(a1, { severity: "HIGH", status: "open", dueDate: new Date(now.getTime() + 2 * 3600e3) }) // urgent
    await alert(a1, { severity: "LOW", status: "open", dueDate: new Date(now.getTime() + DAY) })          // warning (exactly 24 h)
    await alert(a1, { severity: "LOW", status: "open", dueDate: new Date(now.getTime() + 7 * DAY) })      // ok (exactly 7 days)
    await alert(a1, { severity: "LOW", status: "open", dueDate: null })                                    // unscored
    await alert(a1, { severity: "LOW", status: "resolved", dueDate: new Date(now.getTime() - DAY) })      // not open
    const rows = Object.fromEntries((await activeSlaCounts(now)).map(({ status, ...c }) => [status, c]))
    expect(rows.Overdue).toMatchObject({ high: 1 })
    expect(rows.Urgent).toMatchObject({ high: 1 })
    expect(rows.Warning).toMatchObject({ low: 1 })
    expect(rows.OK).toMatchObject({ low: 1 })
    expect(rows.Unscored).toMatchObject({ low: 1 })
    expect(Object.values(rows).reduce((n, c) => n + c.critical + c.high + c.medium + c.low + c.na, 0)).toBe(5)
  })

  it("counts detections and resolutions per week, every status included", async () => {
    const monday = new Date(2026, 10, 2) // a local Monday
    const starts = [new Date(2026, 9, 26), monday]
    await alert(a1, { status: "open", detectedAt: new Date(2026, 9, 26, 0, 0, 0) })      // first moment of week 1
    await alert(a1, { status: "resolved", detectedAt: new Date(2026, 10, 1, 23, 59), resolvedAt: new Date(2026, 10, 3) })
    await alert(a1, { status: "ignored", detectedAt: new Date(2026, 10, 8, 23, 59) })    // last day of week 2
    await alert(a1, { status: "open", detectedAt: new Date(2026, 10, 9) })               // after the last week
    expect(await weeklyCounts("detectedAt", starts)).toEqual([2, 1])
    expect(await weeklyCounts("resolvedAt", starts)).toEqual([0, 1])
  })

  it("averages the days from detection to resolution per tier, for resolved alerts only", async () => {
    const t = new Date("2026-10-01T00:00:00Z")
    await alert(a1, { severity: "HIGH", status: "resolved", detectedAt: t, resolvedAt: new Date(t.getTime() + 2 * DAY) })
    await alert(a1, { severity: "HIGH", status: "resolved", detectedAt: t, resolvedAt: new Date(t.getTime() + 5 * DAY) })
    await alert(a1, { severity: null, cvssScore: null, status: "resolved", detectedAt: t, resolvedAt: new Date(t.getTime() + DAY / 2) })
    await alert(a1, { severity: "HIGH", status: "open", detectedAt: t })
    await alert(a1, { severity: "HIGH", status: "ignored", detectedAt: t, resolvedAt: new Date(t.getTime() + DAY) })
    const rows = Object.fromEntries((await mttrByTier()).map((r) => [r.tier, r]))
    expect(rows.High).toMatchObject({ count: 2 })
    expect(rows.High.avgDays).toBeCloseTo(3.5, 6)
    expect(rows["N/A"]).toMatchObject({ count: 1 })
    expect(rows["N/A"].avgDays).toBeCloseTo(0.5, 6)
    expect(rows.Critical).toEqual({ tier: "Critical", avgDays: 0, count: 0 })
  })

  it("counts as resolved only what was remediated, not what a scan closed without a fix", async () => {
    const resolved = new Date(2026, 10, 3)
    const data = { severity: "HIGH", status: "resolved", detectedAt: new Date(2026, 10, 2), resolvedAt: resolved }
    // Remediated: by a person (no reason, or the reason they gave) and by a package update.
    await alert(a1, { ...data, resolveReason: null })
    await alert(a1, { ...data, resolveReason: "Patched by hand" })
    await alert(a1, { ...data, resolveReason: RESOLVE_REASONS.package_updated })
    // Closed by a scan with nothing fixed: one of each of the other reasons.
    for (const reason of [RESOLVE_REASONS.package_excluded, RESOLVE_REASONS.kernel_inactive, RESOLVE_REASONS.unfixed_left_out, RESOLVE_REASONS.not_reported]) {
      await alert(a1, { ...data, resolveReason: reason })
    }
    await prisma.alertEvent.createMany({
      data: (await prisma.alert.findMany()).map((a) => ({
        alertId: a.id, type: "status_changed", createdAt: resolved,
        data: { from: "open", to: "resolved", ...(a.resolveReason && { reason: a.resolveReason }) },
      })),
    })

    expect(await weeklyCounts("resolvedAt", [new Date(2026, 10, 2)])).toEqual([3])
    expect((await mttrByTier()).find((r) => r.tier === "High")).toMatchObject({ count: 3 })
    const period = { from: new Date(2026, 10, 1), to: new Date(2026, 10, 8) } as Parameters<typeof flows>[0]
    expect((await flows(period))[0]).toMatchObject({ resolved: 3, resolvedHigh: 3 })
  })
})

describe("dashboard counts by source package (findings)", () => {
  let a1 = "", a2 = ""
  beforeEach(async () => {
    await resetDb()
    a1 = (await prisma.asset.create({ data: { name: "web", hostname: "web", osId: "x", osVersionId: "x", osName: "x" } })).id
    a2 = (await prisma.asset.create({ data: { name: "db", hostname: "db", osId: "x", osVersionId: "x", osName: "x" } })).id
  })
  afterAll(() => prisma.$disconnect())

  // One CVE in a kernel split into binary packages: one finding per asset.
  async function kernelCve(assetId: string, cve: string, binaries: string[], data: Record<string, unknown> = {}) {
    for (const name of binaries) {
      await prisma.alert.create({
        data: { assetId, packageName: name, packageVersion: "5.14.0-611.el9", ecosystem: "Red Hat:9", sourcePackage: "kernel", externalId: cve, sources: ["red-hat"], status: "open", ...data },
      })
    }
  }

  it("counts the binary packages of one source and vulnerability once", async () => {
    await kernelCve(a1, "CVE-2026-1", ["kernel", "kernel-core", "kernel-modules"], { severity: "HIGH" })
    await kernelCve(a1, "CVE-2026-2", ["kernel", "kernel-core"], { severity: "LOW", isKev: true })
    await kernelCve(a2, "CVE-2026-1", ["kernel", "kernel-core"], { severity: "HIGH" })
    await prisma.alert.create({ data: { assetId: a1, packageName: "openssl", packageVersion: "3.0.7", ecosystem: "Red Hat:9", externalId: "CVE-2026-3", sources: ["red-hat"], severity: "CRITICAL", status: "resolved" } })

    expect(await alertTotals("binary")).toEqual({ total: 8, open: 7, kev: 2 })
    expect(await alertTotals("source")).toEqual({ total: 4, open: 3, kev: 1 })
    expect((await activeSeverityByAsset("source")).get(a2)).toEqual({ critical: 0, high: 1, medium: 0, low: 0, na: 0 })
    expect((await activeSeverityByAsset("source")).get(a1)).toEqual({ critical: 0, high: 1, medium: 0, low: 1, na: 0 })
    expect(await topPackages("source")).toEqual([{ name: "kernel", count: 3 }])
    expect((await activeKevByAsset("source", [a1, a2])).get(a1)).toBe(1)
    expect((await activeAlertsByAsset(10, "source")).overall).toEqual({ critical: 0, high: 2, medium: 0, low: 1, na: 0 })
  })

  it("gives a finding its most active member's status, and its most severe tier", async () => {
    await kernelCve(a1, "CVE-2026-4", ["kernel"], { status: "resolved", severity: "LOW" })
    await kernelCve(a1, "CVE-2026-4", ["kernel-core"], { status: "ignored", severity: "HIGH" })
    await kernelCve(a1, "CVE-2026-5", ["kernel", "kernel-core"], { status: "resolved" })
    expect((await statusBreakdown("source")).sort((x, y) => x.status.localeCompare(y.status)))
      .toEqual([{ status: "ignored", count: 1 }, { status: "resolved", count: 1 }])
  })

  it("dates a finding from its first detection to its last resolution, and counts it remediated once all are closed", async () => {
    const monday = new Date("2026-11-09T00:00:00")
    const d = (days: number) => new Date(monday.getTime() + days * DAY)
    await kernelCve(a1, "CVE-2026-6", ["kernel"], { status: "resolved", severity: "HIGH", detectedAt: d(-7), resolvedAt: d(1), resolveReason: RESOLVE_REASONS.package_updated })
    await kernelCve(a1, "CVE-2026-6", ["kernel-core"], { status: "resolved", severity: "HIGH", detectedAt: d(-6), resolvedAt: d(2), resolveReason: RESOLVE_REASONS.package_updated })
    // Still open on one binary: not resolved yet.
    await kernelCve(a1, "CVE-2026-7", ["kernel"], { status: "resolved", severity: "HIGH", detectedAt: d(-7), resolvedAt: d(1), resolveReason: RESOLVE_REASONS.package_updated })
    await kernelCve(a1, "CVE-2026-7", ["kernel-core"], { status: "open", severity: "HIGH", detectedAt: d(-7) })

    expect(await weeklyCounts("detectedAt", [new Date(monday.getTime() - 7 * DAY), monday], "source")).toEqual([2, 0])
    expect(await weeklyCounts("resolvedAt", [new Date(monday.getTime() - 7 * DAY), monday], "source")).toEqual([0, 1])
    const high = (await mttrByTier("source")).find((r) => r.tier === "High")
    expect(high).toMatchObject({ count: 1 })
    expect(high!.avgDays).toBeCloseTo(9, 5) // from d(-7) to d(2)
  })

  it("dues a finding with its earliest member, and counts detections since a time per asset", async () => {
    const soon = new Date(Date.now() + 2 * 60 * 60 * 1000)
    const later = new Date(Date.now() + 30 * DAY)
    await kernelCve(a1, "CVE-2026-8", ["kernel"], { severity: "HIGH", dueDate: later })
    await kernelCve(a1, "CVE-2026-8", ["kernel-core"], { severity: "HIGH", dueDate: soon })
    const sla = await activeSlaCounts(new Date(), "source")
    expect(sla.find((r) => r.status === "Urgent")).toMatchObject({ high: 1 })
    expect(sla.find((r) => r.status === "OK")).toMatchObject({ high: 0 })
    expect((await activeSeverityForAssets("source", [a1], new Date(Date.now() - DAY))).get(a1)).toMatchObject({ high: 1 })
    expect((await activeSeverityForAssets("source", [a1], new Date(Date.now() + DAY))).get(a1)).toBeUndefined()
  })
})


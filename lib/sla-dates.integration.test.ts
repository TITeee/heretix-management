import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { auth } from "@/lib/auth"
import { batchSearch, getVulnerabilityById } from "@/lib/heretix-api"
import { BOD_TABLE, BOD_TIMELINES } from "@/lib/bod-26-04"
import { calculateDueDate, DEFAULT_SLA_CONFIG } from "@/lib/sla"
import { recalculateDueDates, syncDueDates } from "@/lib/sla-dates"
import { refreshMetadata } from "@/lib/refresh"
import { scanAsset } from "@/lib/scan"
import { POST as saveSla } from "@/app/api/settings/sla/route"
import { POST as assetTags } from "@/app/api/assets/[id]/tags/route"
import { PATCH as patchAlert } from "@/app/api/alerts/[id]/route"
import { POST as bulkStatus } from "@/app/api/alerts/bulk/route"
import { POST as importVex } from "@/app/api/vex/import/route"
import { POST as importCsv } from "@/app/api/assets/import-csv/route"
import { POST as tagAssets } from "@/app/api/tags/[id]/assets/route"

// The scan an import starts has its own test (lib/scan-after-import.integration.test.ts).
vi.mock("@/lib/scan-after-import", () => ({ queueScanAfterImport: vi.fn().mockResolvedValue({ queued: true }) }))
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
vi.mock("@/lib/slack", () => ({ notifySlackIfNeeded: vi.fn().mockResolvedValue(undefined) }))
vi.mock("@/lib/heretix-api", async () => ({
  ...(await vi.importActual<typeof import("@/lib/heretix-api")>("@/lib/heretix-api")),
  batchSearch: vi.fn().mockResolvedValue([]),
  getVulnerabilityById: vi.fn().mockResolvedValue(null),
  getSourceStatus: vi.fn().mockResolvedValue(null),
}))

const DAY = 24 * 60 * 60 * 1000
const detectedAt = new Date("2026-12-10T10:00:00Z")
const days = (n: number, from = detectedAt) => new Date(from.getTime() + n * DAY)

const setMode = (mode: string) =>
  prisma.setting.upsert({ where: { key: "sla_config" }, create: { key: "sla_config", value: JSON.stringify({ mode }) }, update: { value: JSON.stringify({ mode }) } })
const newAsset = (hostname: string) =>
  prisma.asset.create({ data: { name: hostname, hostname, osId: "debian", osVersionId: "13", osName: "Debian 13" } })
let n = 0
const newAlert = (assetId: string, data: object = {}) =>
  prisma.alert.create({ data: { assetId, packageName: "p", packageVersion: "1", ecosystem: "npm", externalId: `CVE-2026-${++n}`, sources: ["osv"], severity: "HIGH", cvssScore: 7.5, detectedAt, ...data } })
const read = async (id: string) => {
  const a = await prisma.alert.findUniqueOrThrow({ where: { id } })
  return { timeline: a.bodTimeline, due: a.dueDate }
}
const internetFacing = () => prisma.tag.create({ data: { name: "Internet Facing", type: "asset", isDefault: true } })
const post = (body: unknown) => new NextRequest("http://localhost/x", { method: "POST", body: JSON.stringify(body) })
const params = (id: string) => ({ params: Promise.resolve({ id }) })

beforeEach(async () => {
  await resetDb()
  vi.mocked(auth).mockResolvedValue({ user: { id: "u1", email: "u@example.com", name: "U", role: "admin" } } as never)
  vi.mocked(batchSearch).mockReset().mockResolvedValue([])
  vi.mocked(getVulnerabilityById).mockReset().mockResolvedValue(null)
})
afterAll(() => prisma.$disconnect())

describe("BOD 26-04 due dates", () => {
  it("gives each combination of the four facts its timeline and date", async () => {
    await setMode("bod_26_04")
    const tag = await internetFacing()
    const [exposed, internal] = [await newAsset("exposed"), await newAsset("internal")]
    await prisma.assetTag.create({ data: { tagId: tag.id, assetId: exposed.id } })
    const made = []
    for (const r of BOD_TABLE) {
      const a = await newAlert(r.exposed ? exposed.id : internal.id, {
        isKev: r.kev, kevDateAdded: r.kev ? new Date("2026-12-20") : null,
        ssvcAutomatable: r.automatable ? "yes" : "no", ssvcTechnicalImpact: r.total ? "total" : "partial",
      })
      made.push({ id: a.id, r })
    }
    expect(await recalculateDueDates()).toBe(16)
    for (const { id, r } of made) {
      const d = BOD_TIMELINES[r.timeline].days
      expect(await read(id), JSON.stringify(r)).toEqual({ timeline: r.timeline, due: d === null ? null : days(d) })
    }
    // Nothing left to change.
    expect(await recalculateDueDates()).toBe(0)
  })

  it("takes a CVE that CISA has not assessed as not automatable with total impact", async () => {
    await setMode("bod_26_04")
    const tag = await internetFacing()
    const [exposed, internal] = [await newAsset("exposed"), await newAsset("internal")]
    await prisma.assetTag.create({ data: { tagId: tag.id, assetId: exposed.id } })
    const [a, b] = [await newAlert(exposed.id), await newAlert(internal.id)]
    await recalculateDueDates()
    expect(await read(a.id)).toEqual({ timeline: "14d", due: days(14) })
    expect(await read(b.id)).toEqual({ timeline: "next_upgrade", due: null })
  })

  it("counts from the KEV date when that is before detection, through CISA's own due day", async () => {
    await setMode("bod_26_04")
    const asset = await newAsset("h")
    const kev = { isKev: true, ssvcAutomatable: "yes", ssvcTechnicalImpact: "total" }
    // Added on the 1st, 3 days: CISA's due date is the 4th.
    const before = await newAlert(asset.id, { ...kev, kevDateAdded: new Date("2026-12-01") })
    // The same day: detected at 10:00, which is before the day is over.
    const same = await newAlert(asset.id, { ...kev, kevDateAdded: new Date("2026-12-10") })
    const later = await newAlert(asset.id, { ...kev, kevDateAdded: new Date("2026-12-20") })
    // A date left from a listing CISA has withdrawn does not count.
    const withdrawn = await newAlert(asset.id, { ...kev, isKev: false, kevDateAdded: new Date("2026-12-01") })
    await recalculateDueDates()
    expect((await read(before.id)).due).toEqual(new Date("2026-12-04T23:59:59Z"))
    expect((await read(same.id)).due).toEqual(days(3))
    expect((await read(later.id)).due).toEqual(days(3))
    expect(await read(withdrawn.id)).toEqual({ timeline: "60d", due: days(60) })
  })

  it("leaves closed alerts, and dates by severity again when switched back", async () => {
    const asset = await newAsset("h")
    const open = await newAlert(asset.id)
    const done = await newAlert(asset.id, { status: "resolved", dueDate: days(7) })
    expect((await saveSla(post({ ...DEFAULT_SLA_CONFIG, mode: "bod_26_04" }))).status).toBe(200)
    expect(await read(open.id)).toEqual({ timeline: "next_upgrade", due: null })
    expect(await read(done.id)).toEqual({ timeline: null, due: days(7) })
    // A caller that does not know of modes keeps it.
    expect((await (await saveSla(post({ slaCriticalHours: 48 }))).json()).mode).toBe("bod_26_04")
    expect((await saveSla(post({ mode: "other" }))).status).toBe(400)

    await saveSla(post({ ...DEFAULT_SLA_CONFIG, mode: "severity" }))
    expect(await read(open.id)).toEqual({ timeline: null, due: days(7) })
    expect(await prisma.auditLog.count({ where: { action: "sla_recalculated" } })).toBe(2)
  })

  it("follows the Internet Facing tag, from the asset's page and from the tag's, for that asset only", async () => {
    await setMode("bod_26_04")
    const tag = await internetFacing()
    const other = await prisma.tag.create({ data: { name: "Web", type: "asset" } })
    const [asset, untouched] = [await newAsset("h"), await newAsset("other")]
    const [a, b] = [await newAlert(asset.id), await newAlert(untouched.id)]
    await assetTags(post({ add: [other.id] }), params(asset.id))
    expect((await read(a.id)).timeline).toBeNull()
    await assetTags(post({ add: [tag.id] }), params(asset.id))
    expect((await read(a.id)).timeline).toBe("14d")
    await tagAssets(post({ action: "remove", assetIds: [asset.id] }), params(tag.id))
    expect((await read(a.id)).timeline).toBe("next_upgrade")
    await tagAssets(post({ action: "add", assetIds: [asset.id] }), params(tag.id))
    expect((await read(a.id)).timeline).toBe("14d")
    expect((await read(b.id)).timeline).toBeNull()
  })

  it("follows a CSV import that tags an existing asset", async () => {
    await setMode("bod_26_04")
    await internetFacing()
    const a = await newAlert((await newAsset("fw1")).id)
    const rows = [{ name: "fw1", hostname: "fw1", asset_type: "host", vendor: "Fortinet", product: "FortiOS", version: "7.4.9", tags: "Internet Facing" }]
    const res = await importCsv(post({ rows, commit: true, updateExisting: true }))
    expect((await res.json()).results).toMatchObject([{ status: "update" }])
    expect(await read(a.id)).toEqual({ timeline: "14d", due: days(14) })
  })

  it("is set when a closed alert is opened again: on its own, in bulk, and by a VEX import", async () => {
    await setMode("bod_26_04")
    const asset = await newAsset("h")
    // Closed while due dates followed the severity.
    const closed = { status: "resolved", resolvedAt: days(1), dueDate: days(7), ssvcAutomatable: "yes" }
    const [one, bulk, still] = [await newAlert(asset.id, closed), await newAlert(asset.id, closed), await newAlert(asset.id, closed)]
    const vex = await newAlert(asset.id, { ...closed, status: "ignored", ignoreReason: "false_positive", resolvedAt: null })

    expect((await patchAlert(post({ status: "open" }), params(one.id))).status).toBe(200)
    expect((await bulkStatus(post({ status: "in_progress", ids: [bulk.id] }))).status).toBe(200)
    const doc = { bomFormat: "CycloneDX", vulnerabilities: [{ id: vex.externalId, affects: [{ ref: "pkg:npm/p@1" }], analysis: { state: "in_triage" } }] }
    const res = await importVex(new NextRequest(`http://localhost/x?assetId=${asset.id}`, { method: "POST", body: JSON.stringify(doc) }))
    expect(await res.json()).toMatchObject({ applied: 1 })

    for (const a of [one, bulk, vex]) expect(await read(a.id)).toEqual({ timeline: "60d", due: days(60) })
    expect(await read(still.id)).toEqual({ timeline: null, due: days(7) })
  })

  it("is set by a scan whose settings were switched while it ran", async () => {
    const asset = await newAsset("h")
    await prisma.package.create({ data: { assetId: asset.id, name: "lodash", version: "4", rawVersion: "4", ecosystem: "npm", source: "sbom", deps: [] } })
    vi.mocked(batchSearch).mockImplementation(async () => {
      await setMode("bod_26_04")
      return [{ package: "lodash", version: "4", ecosystem: "npm", total: 1, truncated: false, vulnerabilities: [{ id: "m", externalId: "CVE-2026-9", source: "nvd", sources: ["nvd"], severity: "HIGH", cvssScore: 7.5, cvssVector: null, summary: null, publishedAt: null, approximateMatch: false, isKev: false, epssScore: null, epssPercentile: null, fixedVersion: null }] }]
    })
    await scanAsset(asset.id)
    expect(await prisma.alert.findFirstOrThrow()).toMatchObject({ bodTimeline: "next_upgrade", dueDate: null })
  })

  it("follows a finding that gets its CVE later, and with it CISA's assessment", async () => {
    await setMode("bod_26_04")
    const asset = await newAsset("h")
    await prisma.package.create({ data: { assetId: asset.id, name: "lodash", version: "4", rawVersion: "4", ecosystem: "npm", source: "sbom", deps: [] } })
    const answer = (v: object) => vi.mocked(batchSearch).mockResolvedValue([{ package: "lodash", version: "4", ecosystem: "npm", total: 1, truncated: false, vulnerabilities: [{ id: "m", externalId: "GHSA-1", source: "osv", sources: ["osv"], severity: "HIGH", cvssScore: 7.5, cvssVector: null, summary: null, publishedAt: null, approximateMatch: false, isKev: false, epssScore: null, epssPercentile: null, fixedVersion: null, kevDateAdded: null, ssvcAutomatable: null, ssvcTechnicalImpact: null, ...v }] }])
    answer({})
    await scanAsset(asset.id)
    expect((await prisma.alert.findFirstOrThrow()).bodTimeline).toBe("next_upgrade")
    answer({ externalId: "CVE-2026-77", aliases: ["CVE-2026-77", "GHSA-1"], ssvcAutomatable: "yes", ssvcTechnicalImpact: "partial" })
    await scanAsset(asset.id)
    expect(await prisma.alert.findMany()).toMatchObject([{ externalId: "CVE-2026-77", bodTimeline: "60d", ssvcAutomatable: "yes" }])
  })

  it("is set by a scan, from what heretix-api says of the CVE, and changes when that does", async () => {
    await setMode("bod_26_04")
    const asset = await newAsset("h")
    await prisma.package.create({ data: { assetId: asset.id, name: "lodash", version: "4", rawVersion: "4", ecosystem: "npm", source: "sbom", deps: [] } })
    const answer = (cisa: object) => vi.mocked(batchSearch).mockResolvedValue([{
      package: "lodash", version: "4", ecosystem: "npm", total: 1, truncated: false,
      vulnerabilities: [{ id: "m", externalId: "CVE-2026-9", source: "nvd", sources: ["nvd"], severity: "HIGH", cvssScore: 7.5, cvssVector: null, summary: null, publishedAt: null, approximateMatch: false, isKev: false, epssScore: null, epssPercentile: null, fixedVersion: null, ...cisa }],
    }])
    answer({ kevDateAdded: null, ssvcAutomatable: "yes", ssvcTechnicalImpact: "partial" })
    await scanAsset(asset.id)
    const alert = await prisma.alert.findFirstOrThrow()
    expect(alert).toMatchObject({ bodTimeline: "60d", ssvcAutomatable: "yes", ssvcTechnicalImpact: "partial" })
    expect(alert.dueDate).toEqual(days(60, alert.detectedAt))

    answer({ isKev: true, kevDateAdded: "2026-12-01T00:00:00.000Z", ssvcAutomatable: "yes", ssvcTechnicalImpact: "total" })
    await scanAsset(asset.id)
    expect(await read(alert.id)).toEqual({ timeline: "3d_forensic", due: new Date("2026-12-04T23:59:59Z") })

    // An older heretix-api sends none of it: what is known stays.
    answer({ isKev: true })
    await scanAsset(asset.id)
    expect(await prisma.alert.findFirstOrThrow()).toMatchObject({ ssvcAutomatable: "yes", kevDateAdded: new Date("2026-12-01") })
  })

  it("is set by the metadata refresh, which does not make the filled-in alerts look updated", async () => {
    await setMode("bod_26_04")
    const a = await newAlert((await newAsset("h")).id)
    vi.mocked(getVulnerabilityById).mockResolvedValue({ severity: "HIGH", cvssScore: 7.5, isKev: false, kevDateAdded: null, ssvcAutomatable: "yes", ssvcTechnicalImpact: "total" })
    await refreshMetadata()
    expect(await read(a.id)).toEqual({ timeline: "60d", due: days(60) })
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: a.id } })).updatedAt).toEqual(a.updatedAt)
  })
})

describe("due dates by severity", () => {
  it("are the same in bulk as one at a time", async () => {
    const asset = await newAsset("h")
    const cases = [
      ["CRITICAL", 9.8, false], ["HIGH", 10, false], ["MEDIUM", null, false], ["LOW", 2, false],
      ["NONE", 0, false], [null, null, false], [null, 9.1, false], [null, null, true], ["CRITICAL", 9.8, true],
    ] as const
    const made = []
    // From the start, or noticed before and after the High due date (7 days).
    for (const kevNoticedAt of [null, days(2), days(20)]) {
      for (const [severity, cvssScore, isKev] of cases) made.push(await newAlert(asset.id, { severity, cvssScore, isKev, kevNoticedAt, dueDate: new Date("2030-01-01") }))
    }
    await recalculateDueDates()
    for (const a of made) {
      expect((await read(a.id)).due, `${a.severity} ${a.cvssScore} ${a.isKev} ${a.kevNoticedAt}`)
        .toEqual(calculateDueDate(a.severity, a.cvssScore, a.isKev, a.detectedAt, DEFAULT_SLA_CONFIG, a.kevNoticedAt))
    }
  })

  const HOUR = 60 * 60 * 1000
  const expectDueAfterNoticed = async (id: string, since: number) => {
    const a = await prisma.alert.findUniqueOrThrow({ where: { id } })
    expect(a.kevNoticedAt!.getTime()).toBeGreaterThanOrEqual(since)
    expect(a.dueDate).toEqual(new Date(a.kevNoticedAt!.getTime() + 6 * HOUR))
  }

  it("count from the refresh that finds a CVE in KEV, not from detection", async () => {
    const asset = await newAsset("h")
    const start = Date.now()
    const twoDaysAgo = new Date(start - 2 * DAY)
    const recent = await newAlert(asset.id, { detectedAt: twoDaysAgo, dueDate: days(7, twoDaysAgo) })
    const old = await newAlert(asset.id, { detectedAt: days(-60), dueDate: days(-53) })
    vi.mocked(getVulnerabilityById).mockResolvedValue({ severity: "HIGH", cvssScore: 7.5, isKev: true })
    await refreshMetadata()
    await expectDueAfterNoticed(recent.id, start)
    // Overdue by its severity already: joining KEV changes nothing about that.
    expect((await read(old.id)).due).toEqual(days(-53))
    // The next one finds nothing new, and does not start the hours again.
    const before = await read(recent.id)
    await refreshMetadata()
    expect(await read(recent.id)).toEqual(before)
  })

  it("count from the scan that finds a CVE in KEV, but from detection when it was in KEV then", async () => {
    const asset = await newAsset("h")
    await prisma.package.create({ data: { assetId: asset.id, name: "lodash", version: "4", rawVersion: "4", ecosystem: "npm", source: "sbom", deps: [] } })
    const answer = (...found: [string, boolean][]) => vi.mocked(batchSearch).mockResolvedValue([{ package: "lodash", version: "4", ecosystem: "npm", total: found.length, truncated: false, vulnerabilities: found.map(([externalId, isKev]) => ({ id: externalId, externalId, source: "nvd", sources: ["nvd"], severity: "HIGH", cvssScore: 7.5, cvssVector: null, summary: null, publishedAt: null, approximateMatch: false, isKev, epssScore: null, epssPercentile: null, fixedVersion: null })) }])
    answer(["CVE-2026-1001", false], ["CVE-2026-1002", true])
    await scanAsset(asset.id)
    const [later, start] = await prisma.alert.findMany({ orderBy: { externalId: "asc" } })
    expect(start).toMatchObject({ kevNoticedAt: null, dueDate: new Date(start.detectedAt.getTime() + 6 * HOUR) })
    await prisma.alert.update({ where: { id: later.id }, data: { detectedAt: new Date(Date.now() - 3 * DAY) } })
    const since = Date.now()
    answer(["CVE-2026-1001", true], ["CVE-2026-1002", true])
    await scanAsset(asset.id)
    await expectDueAfterNoticed(later.id, since)
    expect((await read(start.id)).due).toEqual(start.dueDate)
  })

  it("are set right for a CVE that joined KEV before this rule, once its alert is open", async () => {
    const asset = await newAsset("h")
    const wrong = { isKev: true, kevNoticedAt: days(2), dueDate: new Date(detectedAt.getTime() + 6 * HOUR) }
    const [open, closed] = [await newAlert(asset.id, wrong), await newAlert(asset.id, { ...wrong, status: "resolved" })]
    const right = new Date(days(2).getTime() + 6 * HOUR)
    await syncDueDates()
    expect((await read(open.id)).due).toEqual(right)
    expect((await read(closed.id)).due).toEqual(wrong.dueDate)
    expect((await patchAlert(post({ status: "open" }), params(closed.id))).status).toBe(200)
    expect((await read(closed.id)).due).toEqual(right)
  })

  it("have the KEV rule again after BOD 26-04, when the CVE joined KEV meanwhile", async () => {
    const asset = await newAsset("h")
    const start = Date.now()
    const twoDaysAgo = new Date(start - 2 * DAY)
    const a = await newAlert(asset.id, { detectedAt: twoDaysAgo })
    await saveSla(post({ ...DEFAULT_SLA_CONFIG, mode: "bod_26_04" }))
    vi.mocked(getVulnerabilityById).mockResolvedValue({ severity: "HIGH", cvssScore: 7.5, isKev: true, kevDateAdded: null, ssvcAutomatable: null, ssvcTechnicalImpact: null })
    await refreshMetadata()
    expect(await read(a.id)).toEqual({ timeline: "14d", due: days(14, twoDaysAgo) })
    await saveSla(post({ ...DEFAULT_SLA_CONFIG, mode: "severity" }))
    await expectDueAfterNoticed(a.id, start)
  })

  it("keep a date from older settings until someone recalculates, but not one from BOD 26-04", async () => {
    const asset = await newAsset("h")
    const old = await newAlert(asset.id, { dueDate: days(1) })
    const bod = await newAlert(asset.id, { bodTimeline: "next_upgrade" })
    await syncDueDates()
    expect((await read(old.id)).due).toEqual(days(1))
    expect(await read(bod.id)).toEqual({ timeline: null, due: days(7) })
  })
})

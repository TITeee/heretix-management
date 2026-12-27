import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import { diffAlertMetadata, type AlertMetadataUpdate } from "./alert-metadata"
import { DEFAULT_SLA_CONFIG } from "./sla"

const alert = {
  packageName: "openssl",
  packageVersion: "3.0.2",
  externalId: "CVE-2026-0001",
  detectedAt: new Date("2026-11-01T00:00:00Z"),
  kevNoticedAt: null as Date | null,
  status: "open",
  cvssScore: 7.5,
  cvssVector: null,
  severity: "HIGH",
  isKev: false,
  epssScore: null,
  epssPercentile: null,
  fixedVersion: null as string | null,
}

const incoming = (over: Partial<AlertMetadataUpdate> = {}): AlertMetadataUpdate => ({
  cvssScore: 7.5,
  cvssVector: null,
  severity: "HIGH",
  summary: null,
  isKev: false,
  epssScore: null,
  epssPercentile: null,
  fixedVersion: null,
  ...over,
})

describe("diffAlertMetadata: fix available", () => {
  it("records the event and a Slack summary when an open alert with no fix gets one", () => {
    const diff = diffAlertMetadata(alert, incoming({ fixedVersion: "3.0.13" }), DEFAULT_SLA_CONFIG)
    expect(diff.changed).toBe(true)
    expect(diff.data.fixedVersion).toBe("3.0.13")
    expect(diff.events).toEqual([{ type: "fix_available", data: { fixedVersion: "3.0.13" } }])
    expect(diff.slack.fixAvailable).toMatchObject({
      packageName: "openssl", packageVersion: "3.0.2", externalId: "CVE-2026-0001", severity: "HIGH", note: "fixed in 3.0.13",
    })
  })

  it("treats an empty string like no fix", () => {
    const diff = diffAlertMetadata({ ...alert, fixedVersion: "" }, incoming({ fixedVersion: "3.0.13" }), DEFAULT_SLA_CONFIG)
    expect(diff.slack.fixAvailable).toBeDefined()
  })

  it("is quiet when the fixed version only changes", () => {
    const diff = diffAlertMetadata({ ...alert, fixedVersion: "3.0.10" }, incoming({ fixedVersion: "3.0.13" }), DEFAULT_SLA_CONFIG)
    expect(diff.changed).toBe(true)
    expect(diff.data.fixedVersion).toBe("3.0.13")
    expect(diff.events).toEqual([])
    expect(diff.slack.fixAvailable).toBeUndefined()
  })

  it("is quiet when the fix is withdrawn, or there still is none", () => {
    expect(diffAlertMetadata({ ...alert, fixedVersion: "3.0.13" }, incoming({ fixedVersion: null }), DEFAULT_SLA_CONFIG).events).toEqual([])
    const same = diffAlertMetadata(alert, incoming(), DEFAULT_SLA_CONFIG)
    expect(same.changed).toBe(false)
    expect(same.slack).toEqual({})
  })

  it("also fires for an alert that is in progress", () => {
    const diff = diffAlertMetadata({ ...alert, status: "in_progress" }, incoming({ fixedVersion: "3.0.13" }), DEFAULT_SLA_CONFIG)
    expect(diff.events).toEqual([{ type: "fix_available", data: { fixedVersion: "3.0.13" } }])
    expect(diff.slack.fixAvailable).toMatchObject({ externalId: "CVE-2026-0001", note: "fixed in 3.0.13" })
  })

  it.each(["ignored", "resolved"])("is quiet for an alert that is %s", (status) => {
    const diff = diffAlertMetadata({ ...alert, status }, incoming({ fixedVersion: "3.0.13" }), DEFAULT_SLA_CONFIG)
    expect(diff.data.fixedVersion).toBe("3.0.13")
    expect(diff.events).toEqual([])
    expect(diff.slack.fixAvailable).toBeUndefined()
  })

  it("is not raised by a caller that has no per-match fixed version (the metadata refresh)", () => {
    const { fixedVersion: _omit, ...withoutFix } = incoming()
    const diff = diffAlertMetadata(alert, withoutFix, DEFAULT_SLA_CONFIG)
    expect(diff.changed).toBe(false)
    expect(diff.slack.fixAvailable).toBeUndefined()
  })

  it("can arrive together with the other changes", () => {
    const diff = diffAlertMetadata(alert, incoming({ fixedVersion: "3.0.13", isKev: true }), DEFAULT_SLA_CONFIG)
    expect(diff.events.map((e) => e.type)).toEqual(["kev_added", "fix_available"])
    expect(diff.slack.kevAdded).toBeDefined()
    expect(diff.slack.fixAvailable).toBeDefined()
  })
})

describe("diffAlertMetadata: due date", () => {
  const now = new Date("2026-11-05T00:00:00Z")
  beforeEach(() => { vi.useFakeTimers({ now }) })
  afterEach(() => { vi.useRealTimers() })

  it("counts from now when the CVE joins KEV, and from detection again when it leaves", () => {
    const joined = diffAlertMetadata(alert, incoming({ isKev: true }), DEFAULT_SLA_CONFIG).data
    expect(joined).toMatchObject({ kevNoticedAt: now, dueDate: new Date("2026-11-05T06:00:00Z") })
    const left = diffAlertMetadata({ ...alert, isKev: true, kevNoticedAt: now }, incoming(), DEFAULT_SLA_CONFIG).data
    expect(left).toMatchObject({ kevNoticedAt: null, dueDate: new Date("2026-11-08T00:00:00Z") })
  })

  it("keeps when KEV was noticed through a later change of tier", () => {
    const noticed = new Date("2026-11-03T00:00:00Z")
    const kev = { ...alert, isKev: true, kevNoticedAt: noticed }
    const { data } = diffAlertMetadata(kev, incoming({ isKev: true, severity: "MEDIUM", cvssScore: 5 }), DEFAULT_SLA_CONFIG)
    expect(data).not.toHaveProperty("kevNoticedAt")
    expect(data.dueDate).toEqual(new Date("2026-11-03T06:00:00Z"))
    // In KEV from the start: from detection, as before.
    const { data: start } = diffAlertMetadata({ ...kev, kevNoticedAt: null }, incoming({ isKev: true, severity: "MEDIUM", cvssScore: 5 }), DEFAULT_SLA_CONFIG)
    expect(start.dueDate).toEqual(new Date("2026-11-01T06:00:00Z"))
  })

  it("is left to syncDueDates under BOD 26-04, which still records when KEV was noticed", () => {
    const change = incoming({ isKev: true })
    const bod = diffAlertMetadata(alert, change, { ...DEFAULT_SLA_CONFIG, mode: "bod_26_04" })
    expect(bod.changed).toBe(true)
    expect(bod.data).not.toHaveProperty("dueDate")
    expect(bod.data.kevNoticedAt).toEqual(now)
  })
})

import { describe, it, expect } from "vitest"
import { isAnnounced, sourceChanges } from "@/lib/source-status"
import { buildSourceChangesMessage } from "@/lib/slack"
import type { SourceStatus } from "@/lib/heretix-api"

const src = (source: string, state: SourceStatus["state"], extra: Partial<SourceStatus> = {}): SourceStatus => ({
  source, label: source.toUpperCase(), state, lastSuccessAt: "2026-12-04T07:00:00.000Z", lastRunAt: null,
  consecutiveFailures: state === "failed" ? 1 : 0, error: null, fetchFailed: null, ...extra,
})

describe("isAnnounced", () => {
  it("waits for a second failure in a row, but not for a stale source", () => {
    expect(isAnnounced(src("nvd", "failed"))).toBe(false)
    expect(isAnnounced(src("nvd", "failed", { consecutiveFailures: 2 }))).toBe(true)
    expect(isAnnounced(src("kev", "stale"))).toBe(true)
    expect(isAnnounced(src("epss", "never_run"))).toBe(false)
    expect(isAnnounced(src("cna", "ok"))).toBe(false)
  })
})

describe("sourceChanges", () => {
  it("announces a problem once, and its end once", () => {
    const failing = [src("nvd", "failed", { consecutiveFailures: 2 }), src("kev", "ok")]
    const first = sourceChanges([], failing)
    expect(first.failing.map((s) => s.source)).toEqual(["nvd"])
    expect(first.notified).toEqual(["nvd"])

    const again = sourceChanges(first.notified, [src("nvd", "failed", { consecutiveFailures: 3 }), src("kev", "ok")])
    expect(again).toMatchObject({ failing: [], recovered: [], notified: ["nvd"] })

    const back = sourceChanges(again.notified, [src("nvd", "ok"), src("kev", "ok")])
    expect(back.recovered.map((s) => s.source)).toEqual(["nvd"])
    expect(back.notified).toEqual([])
  })

  it("forgets a source switched off without announcing it as recovered", () => {
    expect(sourceChanges(["advisory-cisco"], [src("nvd", "ok")])).toEqual({ failing: [], recovered: [], notified: [] })
  })
})

describe("buildSourceChangesMessage", () => {
  it("names each source, why and since when, and the ones updating again", () => {
    const text = buildSourceChangesMessage({
      failing: [
        src("kev", "failed", { label: "CISA KEV", consecutiveFailures: 2, error: "CISA KEV catalog has no entries\nmore" }),
        src("advisory-fortinet", "stale", { label: "Fortinet", lastSuccessAt: null }),
      ],
      recovered: [src("nvd", "ok", { label: "NVD" })],
    }, new Date("2026-12-05T13:00:00.000Z"))
    expect(text).toContain("*2 heretix-api data source(s) not updating*")
    expect(text).toContain("• *CISA KEV*: failed 2 times in a row: CISA KEV catalog has no entries (last updated 2026-12-04 07:00 UTC)")
    expect(text).toContain("• *Fortinet*: no successful run within its limit (never updated)")
    expect(text).toContain("✅ *1 heretix-api data source(s) updating again*: NVD")
    expect(text).not.toContain("more")
  })
})

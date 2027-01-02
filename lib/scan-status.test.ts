import { describe, it, expect } from "vitest"
import { DEFAULT_STALE_HOURS, isScanStale, scanNote } from "@/lib/scan-status"
import { buildScanFailureMessage } from "@/lib/slack"

const HOUR = 3_600_000
const now = new Date("2026-10-11T12:00:00Z")

describe("isScanStale", () => {
  it("is stale when no scan has ever succeeded", () => {
    expect(isScanStale(null, now)).toBe(true)
  })

  it("is not stale just inside the threshold and is just past it", () => {
    const limit = DEFAULT_STALE_HOURS * HOUR
    expect(isScanStale(new Date(now.getTime() - limit), now)).toBe(false)
    expect(isScanStale(new Date(now.getTime() - limit - 1), now)).toBe(true)
  })

  it("takes an explicit threshold", () => {
    expect(isScanStale(new Date(now.getTime() - 2 * HOUR), now, HOUR)).toBe(true)
  })
})

describe("buildScanFailureMessage", () => {
  it("groups assets that failed with the same error", () => {
    const msg = buildScanFailureMessage(10, [
      { assetName: "a", error: "fetch failed\nstack" },
      { assetName: "b", error: "fetch failed" },
      { assetName: "c", error: "timeout" },
    ], now)
    expect(msg).toContain("failed for 3 of 10")
    expect(msg).toContain("• 2 × fetch failed  (a, b)")
    expect(msg).toContain("• 1 × timeout  (c)")
    expect(msg).not.toContain("stack")
  })

  it("shortens long lists of names and of errors", () => {
    const names = Array.from({ length: 6 }, (_, i) => ({ assetName: `n${i}`, error: "same" }))
    expect(buildScanFailureMessage(6, names, now)).toContain("(n0, n1, n2, n3, and 2 more)")

    const errors = Array.from({ length: 7 }, (_, i) => ({ assetName: `n${i}`, error: `e${i}` }))
    expect(buildScanFailureMessage(7, errors, now)).toContain("and 2 other error(s)")
  })
})

const at = new Date("2027-01-01T00:00:00Z")
const attempt = (failed: boolean) => ({ at, failed, error: null })

describe("scanNote", () => {
  it("tells an asset nobody checked from one with no findings", () => {
    expect(scanNote(undefined, null)).toBe("not_scanned")
    expect(scanNote({ lastSuccessAt: null, lastAttempt: null }, null)).toBe("not_scanned")
    expect(scanNote({ lastSuccessAt: at, lastAttempt: attempt(false) }, null)).toBeNull()
  })

  it("says a first scan is under way, but not a later one, whose earlier count stands", () => {
    for (const queued of ["waiting", "running"] as const) {
      expect(scanNote({ lastSuccessAt: null, lastAttempt: null }, queued)).toBe("scanning")
      expect(scanNote({ lastSuccessAt: null, lastAttempt: attempt(true) }, queued)).toBe("scanning")
      expect(scanNote({ lastSuccessAt: at, lastAttempt: attempt(false) }, queued)).toBeNull()
    }
  })

  it("says the latest scan failed, whether or not one worked before", () => {
    expect(scanNote({ lastSuccessAt: null, lastAttempt: attempt(true) }, null)).toBe("failed")
    expect(scanNote({ lastSuccessAt: at, lastAttempt: attempt(true) }, null)).toBe("failed")
    expect(scanNote({ lastSuccessAt: at, lastAttempt: attempt(true) }, "running")).toBe("failed")
  })
})

import { describe, it, expect } from "vitest"
import { dataRereadSince, decideAbsentAlerts, graceEndsAt, isCompleteBatchResult, MISSING_GRACE_MS, relatedSources, type AbsentAlert } from "./scan-resolve"

const now = new Date("2026-10-10T12:00:00Z")
const ago = (ms: number) => new Date(now.getTime() - ms)
const HOUR = 60 * 60 * 1000

const alert = (id: string, cause: AbsentAlert["cause"], missingSince: Date | null = null): AbsentAlert => ({ id, cause, missingSince })

describe("decideAbsentAlerts", () => {
  it("resolves an updated or excluded package's alert at once", () => {
    const d = decideAbsentAlerts([alert("a", "package_updated"), alert("b", "package_excluded")], 100, now)
    expect(d.resolve).toEqual([{ id: "a", cause: "package_updated" }, { id: "b", cause: "package_excluded" }])
    expect(d.startMissing).toEqual([])
    expect(d.held).toEqual([])
  })

  it("resolves an inactive kernel's alert at once, with its own cause", () => {
    const d = decideAbsentAlerts([alert("a", "kernel_inactive")], 100, now)
    expect(d.resolve).toEqual([{ id: "a", cause: "kernel_inactive" }])
    expect(d.startMissing).toEqual([])
  })

  it("starts the grace period at the first miss without resolving", () => {
    const d = decideAbsentAlerts([alert("a", "not_reported")], 100, now)
    expect(d).toEqual({ resolve: [], startMissing: ["a"], held: [], waiting: [] })
  })

  it("keeps waiting while the grace period has not run out, then resolves", () => {
    expect(decideAbsentAlerts([alert("a", "not_reported", ago(MISSING_GRACE_MS - HOUR))], 100, now).resolve).toEqual([])
    expect(decideAbsentAlerts([alert("a", "not_reported", ago(MISSING_GRACE_MS))], 100, now).resolve)
      .toEqual([{ id: "a", cause: "not_reported" }])
  })

  it("holds every ripe alert when a large share of the asset's open alerts would close at once", () => {
    const ripe = Array.from({ length: 12 }, (_, i) => alert(`r${i}`, "not_reported", ago(2 * MISSING_GRACE_MS)))
    const d = decideAbsentAlerts([...ripe, alert("u", "package_updated"), alert("n", "not_reported")], 40, now)
    expect(d.held).toHaveLength(12)
    // Updates and the start of a new grace period are unaffected by the breaker.
    expect(d.resolve).toEqual([{ id: "u", cause: "package_updated" }])
    expect(d.startMissing).toEqual(["n"])
  })

  it("past the grace period, waits while the alert's sources have not been read since it went missing", () => {
    const d = decideAbsentAlerts([{ ...alert("a", "not_reported", ago(2 * MISSING_GRACE_MS)), dataReread: false }], 100, now)
    expect(d).toEqual({ resolve: [], startMissing: [], held: [], waiting: ["a"] })
    // Read again since: resolved as usual; not known either way: as before.
    expect(decideAbsentAlerts([{ ...alert("a", "not_reported", ago(2 * MISSING_GRACE_MS)), dataReread: true }], 100, now).resolve)
      .toEqual([{ id: "a", cause: "not_reported" }])
    expect(decideAbsentAlerts([alert("a", "not_reported", ago(2 * MISSING_GRACE_MS))], 100, now).resolve)
      .toEqual([{ id: "a", cause: "not_reported" }])
  })

  it("does not count waiting alerts towards the circuit breaker, nor delay other causes", () => {
    const waiting = Array.from({ length: 12 }, (_, i) => ({ ...alert(`w${i}`, "not_reported", ago(2 * MISSING_GRACE_MS)), dataReread: false }))
    const d = decideAbsentAlerts([...waiting, alert("u", "package_updated")], 20, now)
    expect(d.held).toEqual([])
    expect(d.waiting).toHaveLength(12)
    expect(d.resolve).toEqual([{ id: "u", cause: "package_updated" }])
  })

  it("does not trip below either threshold: too few alerts, or too small a share", () => {
    const nine = Array.from({ length: 9 }, (_, i) => alert(`r${i}`, "not_reported", ago(2 * MISSING_GRACE_MS)))
    expect(decideAbsentAlerts(nine, 10, now).held).toEqual([])

    const twelve = Array.from({ length: 12 }, (_, i) => alert(`r${i}`, "not_reported", ago(2 * MISSING_GRACE_MS)))
    expect(decideAbsentAlerts(twelve, 545, now).held).toEqual([])
    expect(decideAbsentAlerts(twelve, 545, now).resolve).toHaveLength(12)
  })
})

describe("relatedSources", () => {
  const known = new Set([
    "advisory-redhat-rhel8", "advisory-redhat-rhel9", "advisory-redhat-vex", "osv-AlmaLinux", "osv-Debian", "debian-tracker",
    "osv-Ubuntu", "ubuntu-tracker", "osv-npm", "nvd", "cna", "advisory-fortinet", "advisory-pan", "advisory-microsoft",
  ])

  it("ties a Red Hat finding to all three Red Hat loads, and adds the ecosystem's OSV load", () => {
    expect(relatedSources({ sources: ["red-hat-vex"], ecosystem: "AlmaLinux:8" }, known).sort())
      .toEqual(["advisory-redhat-rhel8", "advisory-redhat-rhel9", "advisory-redhat-vex", "osv-AlmaLinux"])
  })

  it("ties an OSV finding to its ecosystem's load, and Debian and Ubuntu to their trackers", () => {
    expect(relatedSources({ sources: ["osv"], ecosystem: "Debian:12" }, known).sort()).toEqual(["debian-tracker", "osv-Debian"])
    expect(relatedSources({ sources: ["osv"], ecosystem: "Ubuntu:24.04:LTS" }, known).sort()).toEqual(["osv-Ubuntu", "ubuntu-tracker"])
    expect(relatedSources({ sources: ["osv", "nvd"], ecosystem: "npm" }, known).sort()).toEqual(["nvd", "osv-npm"])
  })

  it("names vendor advisory loads, Palo Alto's by its own job name", () => {
    expect(relatedSources({ sources: ["fortinet"], ecosystem: "advisory" }, known)).toEqual(["advisory-fortinet"])
    expect(relatedSources({ sources: ["paloalto"], ecosystem: "advisory" }, known)).toEqual(["advisory-pan"])
    expect(relatedSources({ sources: ["advisory-microsoft", "cna"], ecosystem: "advisory" }, known).sort()).toEqual(["advisory-microsoft", "cna"])
  })

  it("leaves out what heretix-api does not list", () => {
    expect(relatedSources({ sources: ["sophos", "something-new"], ecosystem: "Gentoo" }, known)).toEqual([])
    expect(relatedSources({ sources: ["red-hat"], ecosystem: null }, new Set())).toEqual([])
  })
})

describe("dataRereadSince", () => {
  const since = ago(5 * 24 * HOUR)
  const runs = new Map<string, Date | null>([["a", ago(HOUR)], ["b", ago(6 * 24 * HOUR)], ["never", null]])

  it("is true only when every source completed a run after the alert went missing", () => {
    expect(dataRereadSince(["a"], runs, since)).toBe(true)
    expect(dataRereadSince(["a", "b"], runs, since)).toBe(false)
    expect(dataRereadSince(["never"], runs, since)).toBe(false)
  })

  it("is true with no related source at all, so such an alert resolves as before", () => {
    expect(dataRereadSince([], runs, since)).toBe(true)
  })
})

describe("graceEndsAt", () => {
  it("is the end of the grace period", () => {
    expect(graceEndsAt(ago(0)).getTime() - now.getTime()).toBe(MISSING_GRACE_MS)
  })
})

describe("isCompleteBatchResult", () => {
  const results = (n: number) => Array(n).fill({})

  it("trusts heretix-api's truncated flag, whatever the count", () => {
    // A Windows Server with 977 findings, all returned.
    expect(isCompleteBatchResult({ vulnerabilities: results(977), truncated: false })).toBe(true)
    expect(isCompleteBatchResult({ vulnerabilities: results(5000), truncated: true })).toBe(false)
  })

  it("without the flag, counts an answer at the old 500 cap as cut", () => {
    expect(isCompleteBatchResult({ vulnerabilities: results(499) })).toBe(true)
    expect(isCompleteBatchResult({ vulnerabilities: results(500) })).toBe(false)
  })
})

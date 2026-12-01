import { describe, it, expect } from "vitest"
import { buildSourceRows, findingSummary, findingsBySource, groupFindings, type FindingAlert } from "./source-view"

const alert = (over: Partial<FindingAlert>): FindingAlert => ({
  findingKey: "a::glibc::2.39::CVE-1", packageName: "libc6", sourcePackage: "glibc", severity: "HIGH", cvssScore: null, isKev: false, ...over,
})

describe("groupFindings", () => {
  it("counts the binaries of one source reporting one CVE as one finding", () => {
    const findings = groupFindings([alert({}), alert({ packageName: "libc-bin" }), alert({ packageName: "locales" })])
    expect(findings).toEqual([{ source: "glibc", tier: "high", kev: false }])
  })

  it("keeps another CVE, another version and another source apart", () => {
    const findings = groupFindings([
      alert({}),
      alert({ findingKey: "a::glibc::2.39::CVE-2" }),
      alert({ findingKey: "a::glibc::2.40::CVE-1" }),
      alert({ findingKey: "a::bash::5::CVE-1", packageName: "bash", sourcePackage: null }),
    ])
    expect(findings).toHaveLength(4)
    expect(findings.find((f) => f.source === "bash")).toBeDefined()
  })

  it("takes the most severe member's tier and any KEV member", () => {
    const [f] = groupFindings([alert({ severity: "LOW" }), alert({ packageName: "libc-bin", severity: "CRITICAL", isKev: true })])
    expect(f).toEqual({ source: "glibc", tier: "critical", kev: true })
  })

  it("lets an alert with no key stand alone", () => {
    expect(groupFindings([alert({ findingKey: null }), alert({ findingKey: null })])).toHaveLength(2)
  })
})

describe("findingsBySource and findingSummary", () => {
  const alerts = [
    alert({}), alert({ packageName: "libc-bin" }),
    alert({ findingKey: "a::glibc::2.39::CVE-2", severity: "MEDIUM", isKev: true }),
    alert({ findingKey: "a::bash::5::CVE-1", packageName: "bash", sourcePackage: null, severity: "CRITICAL" }),
  ]

  it("counts per source and tier", () => {
    const by = findingsBySource(alerts)
    expect(by.glibc).toMatchObject({ high: 1, medium: 1, critical: 0 })
    expect(by.bash).toMatchObject({ critical: 1 })
  })

  it("gives the summary badges' numbers, with the KEV count", () => {
    expect(findingSummary(alerts)).toEqual({ summary: { HIGH: 1, MEDIUM: 1, CRITICAL: 1 }, kevCount: 1, total: 3 })
  })
})

describe("buildSourceRows", () => {
  it("lists each source once with its binaries, a package with no source being its own", () => {
    const rows = buildSourceRows(
      [{ name: "libc6" }, { name: "libc-bin" }, { name: "requests" }],
      (p) => (p.name.startsWith("libc") ? "glibc" : null),
      findingsBySource([alert({})]),
    )
    expect(rows.map((r) => [r.name, r.binaries, r.count])).toEqual([
      ["glibc", ["libc-bin", "libc6"], 1],
      ["requests", ["requests"], 0],
    ])
  })
})

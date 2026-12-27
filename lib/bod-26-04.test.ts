import { describe, it, expect } from "vitest"
import { BOD_TABLE, cisaFactsOf, countsFromKev, sameCisaFacts } from "./bod-26-04"
import { alertSlaStatus } from "./sla"

// CISA's Table 1, typed out apart from the code: Exposed, KEV, Automatable, Technical Impact.
const TABLE_1 = `
Y Y Y T 3d_forensic
Y Y N T 3d_forensic
N Y Y T 3d_forensic
Y Y Y P 3d
Y N Y T 3d
Y Y N P 14d
Y N Y P 14d
Y N N T 14d
N Y Y P 14d
N Y N T 14d
N Y N P 14d
Y N N P 60d
N N Y T 60d
N N Y P 60d
N N N T next_upgrade
N N N P next_upgrade`.trim().split("\n").sort()

describe("BOD_TABLE", () => {
  it("is CISA's Table 1, every combination once", () => {
    const yn = (v: boolean) => (v ? "Y" : "N")
    const rows = BOD_TABLE.map((r) => `${yn(r.exposed)} ${yn(r.kev)} ${yn(r.automatable)} ${r.total ? "T" : "P"} ${r.timeline}`)
    expect(rows.sort()).toEqual(TABLE_1)
    expect(new Set(rows.map((r) => r.slice(0, 7))).size).toBe(16)
  })
})

describe("cisaFactsOf", () => {
  it("tells a heretix-api that does not send the facts from a CVE CISA has none for", () => {
    expect(cisaFactsOf({})).toBeNull()
    expect(cisaFactsOf({ kevDateAdded: null, ssvcAutomatable: null, ssvcTechnicalImpact: null }))
      .toEqual({ kevDateAdded: null, ssvcAutomatable: null, ssvcTechnicalImpact: null })
  })

  it("compares the date by its value", () => {
    const v = { kevDateAdded: "2026-12-20T00:00:00.000Z", ssvcAutomatable: "yes", ssvcTechnicalImpact: "total" }
    expect(sameCisaFacts(cisaFactsOf(v)!, cisaFactsOf(v)!)).toBe(true)
    expect(sameCisaFacts(cisaFactsOf(v)!, { ...cisaFactsOf(v)!, kevDateAdded: null })).toBe(false)
  })
})

describe("countsFromKev", () => {
  it("only when the KEV day was over before the detection", () => {
    const a = { isKev: true, kevDateAdded: "2026-12-10T00:00:00.000Z" }
    expect(countsFromKev({ ...a, detectedAt: "2026-12-10T10:00:00Z" })).toBe(false)
    expect(countsFromKev({ ...a, detectedAt: "2026-12-11T00:00:00Z" })).toBe(true)
    expect(countsFromKev({ ...a, isKev: false, detectedAt: "2026-12-11T00:00:00Z" })).toBe(false)
    expect(countsFromKev({ ...a, kevDateAdded: null, detectedAt: "2026-12-11T00:00:00Z" })).toBe(false)
  })
})

describe("alertSlaStatus", () => {
  it("tells Next upgrade from Unscored, and a due date from both", () => {
    const now = new Date("2026-12-27T00:00:00Z")
    expect(alertSlaStatus({ dueDate: null, bodTimeline: "next_upgrade" }, now)).toBe("next_upgrade")
    expect(alertSlaStatus({ dueDate: null, bodTimeline: null }, now)).toBe("unscored")
    expect(alertSlaStatus({ dueDate: "2026-12-26T00:00:00Z", bodTimeline: "3d" }, now)).toBe("overdue")
  })
})

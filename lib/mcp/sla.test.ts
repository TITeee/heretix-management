import { describe, it, expect } from "vitest"
import { DEFAULT_SLA_CONFIG } from "@/lib/sla"
import { slaBrief, slaDetail, SLA_STATUS_MEANING } from "./sla"

const HOUR = 3_600_000
const now = new Date("2026-12-29T00:00:00Z")
const at = (h: number) => new Date(now.getTime() + h * HOUR)
const bySeverity = { ...DEFAULT_SLA_CONFIG, slaEnabled: true, mode: "severity" as const }
const byBod = { ...bySeverity, mode: "bod_26_04" as const }
const alert = {
  status: "open", dueDate: at(-1) as Date | null, bodTimeline: null as string | null, severity: "HIGH", cvssScore: 7.5,
  isKev: false, detectedAt: at(-100), kevNoticedAt: null, kevDateAdded: null, ssvcAutomatable: null as string | null, ssvcTechnicalImpact: null as string | null,
}

describe("slaBrief", () => {
  it.each([
    [at(-1), null, "overdue"],
    [at(5), null, "urgent"],
    [at(72), null, "warning"],
    [at(24 * 30), null, "ok"],
    [null, null, "unscored"],
    [null, "next_upgrade", "next_upgrade"],
  ])("due %s, timeline %s: %s", (dueDate, bodTimeline, status) => {
    expect(slaBrief({ status: "open", dueDate, bodTimeline }, bySeverity, now)).toEqual({ status, dueDate: dueDate?.toISOString() ?? null })
  })

  it("gives no date while SLA tracking is off, or once the alert is closed", () => {
    expect(slaBrief(alert, { ...bySeverity, slaEnabled: false }, now)).toEqual({ status: "disabled", dueDate: null })
    for (const status of ["resolved", "ignored"]) expect(slaBrief({ ...alert, status }, bySeverity, now)).toEqual({ status: "closed", dueDate: null })
    expect(slaBrief({ ...alert, status: "in_progress" }, bySeverity, now).status).toBe("overdue")
  })
})

describe("slaDetail", () => {
  it("names the severity a due date rests on", () => {
    expect(slaDetail(alert, true, bySeverity, now)).toMatchObject({
      status: "overdue", meaning: SLA_STATUS_MEANING.overdue, mode: "severity", basis: { severity: "high", kev: false, detectedAt: at(-100).toISOString() },
    })
  })

  it("names CISA's facts under BOD 26-04, and says when stand-ins were used", () => {
    expect(slaDetail({ ...alert, isKev: true, kevDateAdded: at(-48), ssvcAutomatable: "yes", ssvcTechnicalImpact: "total" }, true, byBod, now)).toMatchObject({
      mode: "bod_26_04", basis: { internetFacing: true, kev: true, kevDateAdded: "2026-12-27", automatable: "yes", technicalImpact: "total", assumed: false },
    })
    expect(slaDetail(alert, false, byBod, now)).toMatchObject({ basis: { assumed: true, internetFacing: false } })
  })

  it("has no mode or basis when no due date applies", () => {
    expect(slaDetail({ ...alert, status: "resolved" }, false, byBod, now)).toEqual({ status: "closed", dueDate: null, meaning: SLA_STATUS_MEANING.closed })
  })
})

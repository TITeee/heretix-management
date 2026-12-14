import { describe, it, expect } from "vitest"
import { alertsHref, isMyTeamsFilter } from "./my-teams"
import { parseAlertQuery } from "./query-params"

describe("the Alerts list's My teams view", () => {
  it("opens on the user's teams and the assets with no team, and on everything for a user in no team", () => {
    expect(alertsHref(["t2", "t1"])).toBe("/alerts?team=t1,t2,none")
    expect(alertsHref([])).toBe("/alerts")
  })

  it("reads back from the list's own query as the same view", () => {
    const href = alertsHref(["t2", "t1"])
    const q = parseAlertQuery(new URLSearchParams(href.split("?")[1]))
    expect(isMyTeamsFilter(q.teamIds, ["t1", "t2"])).toBe(true)
  })

  it("is not the view once a team is added or taken away", () => {
    expect(isMyTeamsFilter(["t1", "none"], ["t1", "t2"])).toBe(false)
    expect(isMyTeamsFilter(["t1", "t2", "t3", "none"], ["t1", "t2"])).toBe(false)
    expect(isMyTeamsFilter(["t1", "t2"], ["t1", "t2"])).toBe(false)
    expect(isMyTeamsFilter([], [])).toBe(false)
  })
})

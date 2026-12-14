import { describe, it, expect } from "vitest"
import { isMyTeamsFilter, myTeamsHref, teamParam } from "./my-teams"
import { parseAlertQuery } from "@/lib/alerts/query-params"

describe("the My teams view of the Alerts and Assets lists", () => {
  it("opens on the user's teams, and on everything for a user in no team", () => {
    expect(myTeamsHref("/alerts", ["t2", "t1"])).toBe("/alerts?team=t1,t2")
    expect(myTeamsHref("/assets", ["t1"])).toBe("/assets?team=t1")
    expect(myTeamsHref("/assets", [])).toBe("/assets")
  })

  it("reads back from the list's own query as the same view", () => {
    const href = myTeamsHref("/alerts", ["t2", "t1"])
    const q = parseAlertQuery(new URLSearchParams(href.split("?")[1]))
    expect(isMyTeamsFilter(q.teamIds, ["t1", "t2"])).toBe(true)
    expect(isMyTeamsFilter(teamParam(new URLSearchParams(myTeamsHref("/assets", ["t2", "t1"]).split("?")[1]).get("team") ?? undefined), ["t1", "t2"])).toBe(true)
    expect(teamParam(undefined)).toEqual([])
    expect(teamParam(["a,b", "none"])).toEqual(["a", "b", "none"])
  })

  it("is not the view once a team is added or taken away", () => {
    expect(isMyTeamsFilter(["t1"], ["t1", "t2"])).toBe(false)
    expect(isMyTeamsFilter(["t1", "t2", "none"], ["t1", "t2"])).toBe(false)
    expect(isMyTeamsFilter(["t1", "t2", "t3"], ["t1", "t2"])).toBe(false)
    expect(isMyTeamsFilter([], [])).toBe(false)
  })
})

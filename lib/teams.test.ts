import { describe, it, expect } from "vitest"
import { memberIdList, teamDescription, teamNameProblem, TEAM_DESCRIPTION_MAX, TEAM_NAME_MAX } from "./teams"

describe("teams", () => {
  it("trims a name and refuses an empty or too long one", () => {
    expect(teamNameProblem("  Web ")).toEqual({ name: "Web" })
    expect(teamNameProblem("   ")).toHaveProperty("error")
    expect(teamNameProblem(undefined)).toHaveProperty("error")
    expect(teamNameProblem(5)).toHaveProperty("error")
    expect(teamNameProblem("x".repeat(TEAM_NAME_MAX))).toEqual({ name: "x".repeat(TEAM_NAME_MAX) })
    expect(teamNameProblem("x".repeat(TEAM_NAME_MAX + 1))).toHaveProperty("error")
  })

  it("clears a description with null or an empty text", () => {
    expect(teamDescription(null)).toEqual({ description: null })
    expect(teamDescription("")).toEqual({ description: null })
    expect(teamDescription("  ")).toEqual({ description: null })
    expect(teamDescription(" Servers ")).toEqual({ description: "Servers" })
    expect(teamDescription(3)).toHaveProperty("error")
    expect(teamDescription("x".repeat(TEAM_DESCRIPTION_MAX + 1))).toHaveProperty("error")
  })

  it("takes a list of ids without repeats", () => {
    expect(memberIdList(["a", "b", "a"])).toEqual({ ids: ["a", "b"] })
    expect(memberIdList([])).toEqual({ ids: [] })
    expect(memberIdList("a")).toHaveProperty("error")
    expect(memberIdList([1])).toHaveProperty("error")
  })
})

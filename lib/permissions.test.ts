import { describe, it, expect } from "vitest"
import { canEditAsset, canWrite, isRole, ROLES } from "./permissions"

describe("permissions", () => {
  it("lets admins and operators change things, and nobody else", () => {
    expect(canWrite("admin")).toBe(true)
    expect(canWrite("operator")).toBe(true)
    expect(canWrite("viewer")).toBe(false)
    // An unknown or missing role is refused, not trusted.
    expect(canWrite("root")).toBe(false)
    expect(canWrite("")).toBe(false)
    expect(canWrite(undefined)).toBe(false)
    expect(canWrite(null)).toBe(false)
  })

  it("knows the three roles", () => {
    expect([...ROLES]).toEqual(["admin", "operator", "viewer"])
    expect(isRole("viewer")).toBe(true)
    expect(isRole("owner")).toBe(false)
    expect(isRole(undefined)).toBe(false)
  })

  it("lets an operator change the assets of their teams and those with no team", () => {
    expect(canEditAsset("operator", ["t1", "t2"], "t2")).toBe(true)
    expect(canEditAsset("operator", ["t1"], null)).toBe(true)
    expect(canEditAsset("operator", ["t1"], undefined)).toBe(true)
    expect(canEditAsset("operator", ["t1"], "t3")).toBe(false)
    expect(canEditAsset("operator", [], "t3")).toBe(false)
    expect(canEditAsset("admin", [], "t3")).toBe(true)
    expect(canEditAsset("viewer", ["t1"], "t1")).toBe(false)
    expect(canEditAsset("viewer", [], null)).toBe(false)
    expect(canEditAsset(undefined, [], null)).toBe(false)
  })
})

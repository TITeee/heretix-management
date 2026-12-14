import { describe, it, expect } from "vitest"
import { canWrite, isRole, ROLES } from "./permissions"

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
})

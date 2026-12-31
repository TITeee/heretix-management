import { describe, it, expect } from "vitest"
import { groupAlertIds, notesAlertIds } from "./group-change"

const m = (id: string, notes: string | null = null) => ({ id, packageName: id, notes })

describe("groupAlertIds", () => {
  it("is the open alert alone outside a grouped row", () => {
    expect(groupAlertIds("a", undefined)).toEqual(["a"])
  })

  it("is every alert of the row once, the open one first", () => {
    expect(groupAlertIds("b", [m("a"), m("b"), m("c")])).toEqual(["b", "a", "c"])
  })
})

describe("notesAlertIds", () => {
  it("covers the row when no package has notes", () => {
    expect(notesAlertIds({ id: "a", notes: null }, [m("a"), m("b", ""), m("c", " ")])).toEqual(["a", "b", "c"])
  })

  it("covers the packages with the same notes, and leaves out one with its own", () => {
    expect(notesAlertIds({ id: "a", notes: "Ticket 1" }, [m("a", "Ticket 1"), m("b", "Ticket 1 "), m("c", "Other"), m("d")])).toEqual(["a", "b"])
  })

  it("does not write over a package's notes when the open alert has none", () => {
    expect(notesAlertIds({ id: "a", notes: null }, [m("a"), m("b", "Keep me")])).toEqual(["a"])
  })
})

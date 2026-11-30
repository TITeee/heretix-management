import { describe, it, expect } from "vitest"
import { summarizeUsedBy, usedByOptions } from "./used-by"

describe("summarizeUsedBy", () => {
  it("shows the first two names and counts the rest", () => {
    expect(summarizeUsedBy(["a.service", "b.service", "c.service", "d.service"])).toEqual({ shown: ["a.service", "b.service"], more: 2 })
  })

  it("shows all of a short list, and nothing for none", () => {
    expect(summarizeUsedBy(["a.service"])).toEqual({ shown: ["a.service"], more: 0 })
    expect(summarizeUsedBy([])).toEqual({ shown: [], more: 0 })
    expect(summarizeUsedBy(undefined)).toEqual({ shown: [], more: 0 })
  })
})

describe("usedByOptions", () => {
  it("lists each name once, sorted, over all the packages", () => {
    expect(usedByOptions([
      { usedBy: ["ssh.service", "nginx.service"] },
      { usedBy: ["nginx.service", "bash"] },
      {},
      { usedBy: [] },
    ])).toEqual(["bash", "nginx.service", "ssh.service"])
  })

  it("is empty when no package says what uses it, which hides the filter", () => {
    expect(usedByOptions([{}, { usedBy: [] }])).toEqual([])
  })
})

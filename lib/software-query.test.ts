import { describe, expect, it } from "vitest"
import { parseSoftwareQuery, softwareQueryIsFiltered, softwareQueryToSearchParams, softwareTypeLabel } from "./software-query"

describe("software query", () => {
  it("falls back to the defaults", () => {
    const query = parseSoftwareQuery({ page: "x", size: "7", q: "  " })
    expect(query).toEqual({ page: 1, pageSize: 25, q: null, version: null, types: [], assets: [], tags: [], sort: null })
    expect(softwareQueryIsFiltered(query)).toBe(false)
    expect(softwareQueryToSearchParams(query).toString()).toBe("")
  })

  it("survives the round trip through the URL", () => {
    const query = { page: 3, pageSize: 50, q: "c++, 100%", version: "1.2+b", types: ["", "Ubuntu:24.04:LTS", "a,b"], assets: ["x", "y"], tags: ["t1", "t2"], sort: { column: "asset" as const, desc: true } }
    const params = softwareQueryToSearchParams(query)
    const back = parseSoftwareQuery(Object.fromEntries([...new Set(params.keys())].map((k) => [k, params.getAll(k)])))
    expect(back).toEqual(query)
    expect(softwareQueryIsFiltered(back)).toBe(true)
  })

  it("ignores a column it does not sort by", () => {
    expect(parseSoftwareQuery({ sort: "id", dir: "desc" }).sort).toBeNull()
    expect(parseSoftwareQuery({ sort: "version" }).sort).toEqual({ column: "version", desc: false })
  })

  it("names the types", () => {
    expect(["", "npm", "installed-program"].map(softwareTypeLabel)).toEqual(["Other", "npm", "Installed program"])
  })
})

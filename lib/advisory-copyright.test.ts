import { describe, it, expect } from "vitest"
import { copyrightMessageOf, copyrightNoticesOf } from "./advisory-copyright"

// As in a Wordfence Intelligence record (v3 feed, 2026-11-28).
const raw = {
  id: "000229b1-9ea9-4303-a79b-9ff24d1a8532",
  copyrights: {
    message: "This record contains material that is subject to copyright",
    defiant: {
      notice: "Copyright 2012-2026 Defiant Inc.",
      license: "Defiant hereby grants you a perpetual, worldwide, non-exclusive ... license.",
      license_url: "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/",
    },
    mitre: {
      notice: "Copyright 1999-2026 The MITRE Corporation",
      license: "CVE Usage: MITRE hereby grants you ... license.",
      license_url: "https://www.cve.org/Legal/TermsOfUse",
    },
  },
}

describe("copyrightNoticesOf", () => {
  it("reads each notice with its license and link, in the record's order", () => {
    expect(copyrightNoticesOf(raw)).toEqual([
      { notice: "Copyright 2012-2026 Defiant Inc.", license: raw.copyrights.defiant.license, licenseUrl: raw.copyrights.defiant.license_url },
      { notice: "Copyright 1999-2026 The MITRE Corporation", license: raw.copyrights.mitre.license, licenseUrl: "https://www.cve.org/Legal/TermsOfUse" },
    ])
    expect(copyrightMessageOf(raw)).toBe("This record contains material that is subject to copyright")
  })

  it("is empty for a record without notices, as every other source's is", () => {
    expect(copyrightNoticesOf(null)).toEqual([])
    expect(copyrightNoticesOf({ zabbix_component: ["Agent2"] })).toEqual([])
    expect(copyrightNoticesOf({ copyrights: "x" })).toEqual([])
    expect(copyrightMessageOf({})).toBeNull()
  })

  it("leaves out a notice with no text and a license link that is not http(s)", () => {
    const got = copyrightNoticesOf({ copyrights: { a: { notice: "" }, b: { notice: "N", license_url: "javascript:alert(1)" } } })
    expect(got).toEqual([{ notice: "N", license: null, licenseUrl: null }])
  })
})

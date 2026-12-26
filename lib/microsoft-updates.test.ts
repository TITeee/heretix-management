import { describe, it, expect } from "vitest"
import { isMicrosoftProduct, isWindowsServer, kbsOf, laterUpdateText } from "./microsoft-updates"

const detail = (fixes: unknown, source = "advisory-microsoft") => ({ advisoryVulnerabilities: [{ source, rawData: { fixes } }] })
const fix = (kb: unknown, product = "Windows Server 2022", fixedBuild = "10.0.20348.6019") => ({ kb, product, fixedBuild })

describe("kbsOf", () => {
  it("takes the KB of the same product at exactly the target build", () => {
    const d = detail([fix("5143584"), fix("5143582", "Windows Server 2019", "10.0.17763.9625"), fix("5133464", "Windows Server 2022", "10.0.20348.6016")])
    expect(kbsOf(d, "Windows Server 2022", "10.0.20348.6019")).toEqual(["5143584"])
    expect(kbsOf(d, "windows server 2022 ", "10.0.20348.6016")).toEqual(["5133464"])
    expect(kbsOf(d, "Windows Server 2025", "10.0.20348.6019")).toEqual([])
  })

  it("ignores other sources, missing data and anything that is not a KB number", () => {
    expect(kbsOf(detail([fix("5143584")], "fortinet"), "Windows Server 2022", "10.0.20348.6019")).toEqual([])
    expect(kbsOf(detail([fix(""), fix("5143584&x=1"), fix(5143584), null]), "Windows Server 2022", "10.0.20348.6019")).toEqual([])
    for (const d of [null, {}, detail(undefined), { advisoryVulnerabilities: [{ source: "advisory-microsoft", rawData: null }] }]) {
      expect(kbsOf(d, "Windows Server 2022", "10.0.20348.6019")).toEqual([])
    }
  })
})

it("tells Microsoft's products from other vendors'", () => {
  expect(["Windows Server 2022", "Microsoft .NET Framework 4.8 on Windows Server 2022", "Microsoft SQL Server 2022"].map(isMicrosoftProduct)).toEqual([true, true, true])
  expect(["FortiOS", "Node.js", "PAN-OS"].map(isMicrosoftProduct)).toEqual([false, false, false])
  expect(isWindowsServer("Microsoft .NET Framework 4.8 on Windows Server 2022")).toBe(false)
  expect(laterUpdateText("Microsoft Exchange Server")).not.toContain("cumulative")
})

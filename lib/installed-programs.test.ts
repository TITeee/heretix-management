import { describe, it, expect } from "vitest"
import { convertCycloneDXToInventory, type CycloneDXComponent } from "./cyclonedx"

const program = (name: string, version?: string, publisher?: string, installedFor: string[] = []): CycloneDXComponent => ({
  type: "application", name, version, scope: "excluded", purl: `pkg:generic/${encodeURIComponent(name)}${version ? `@${version}` : ""}`,
  ...(publisher ? { supplier: { name: publisher } } : {}),
  properties: [{ name: "heretix:ecosystem", value: "" }, { name: "heretix:source", value: "windows-uninstall" }, { name: "heretix:category", value: "installed-program" }, ...installedFor.map((value) => ({ name: "heretix:installed-for", value }))],
})

describe("installed programs of a heretix-cli SBOM", () => {
  it("are kept apart from the packages, with their publisher", () => {
    const inv = convertCycloneDXToInventory({
      metadata: { component: { name: "win-01" } },
      components: [
        { type: "library", name: "Windows Server 2022", version: "10.0.20348.6016", purl: "pkg:generic/microsoft/Windows%20Server%202022@10.0.20348.6016", properties: [{ name: "heretix:ecosystem", value: "advisory" }] },
        program("7-Zip 24.08 (x64)", "24.08", "Igor Pavlov", ["All users"]),
        program("7-Zip 24.08 (x64)", "24.08", "Igor Pavlov", ["WIN\\taro", "All users"]),
        program("Agent"),
        program("  "),
      ],
    })
    expect(inv.packages.map((p) => p.name)).toEqual(["Windows Server 2022"])
    expect(inv.installedPrograms).toEqual([
      { name: "7-Zip 24.08 (x64)", version: "24.08", publisher: "Igor Pavlov", installedFor: ["All users", "WIN\\taro"] },
      { name: "Agent", version: "", publisher: null, installedFor: [] },
    ])
  })

  it("leaves another scanner's application components as packages", () => {
    const inv = convertCycloneDXToInventory({ components: [{ type: "application", name: "app", version: "1.0", purl: "pkg:npm/app@1.0" }] })
    expect(inv.packages).toHaveLength(1)
    expect(inv.installedPrograms).toEqual([])
  })
})

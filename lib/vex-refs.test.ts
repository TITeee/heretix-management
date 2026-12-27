import { describe, it, expect } from "vitest"
import { vexRefResolver } from "./vex-refs"

const serialNumber = "urn:uuid:3E671687-395b-41f5-a30f-a58921a69b79"
const rpm = "pkg:rpm/rocky/openssl-libs@3.0.7-24.el9?arch=x86_64&distro=rocky-9.3&epoch=1"
const bom = {
  serialNumber,
  components: [
    { "bom-ref": "uuid-1", purl: rpm, version: "1:3.0.7-24.el9" },
    { "bom-ref": "app", name: "app", components: [{ "bom-ref": "nested", purl: "pkg:npm/lodash@4.17.20" }] },
    { "bom-ref": "bare", purl: "pkg:npm/minimist", version: "1.2.5" },
    { "bom-ref": "no-purl", name: "lodash", version: "4.17.20" },
    null,
  ],
}

describe("vexRefResolver", () => {
  const read = (ref: string) => {
    const p = vexRefResolver(bom)(ref)
    return p && `${p.ecosystem} ${p.name} ${p.version}`
  }

  it.each([
    ["a component's id", "uuid-1", "Rocky Linux:9 openssl-libs 1:3.0.7-24.el9"],
    ["a nested component", "nested", "npm lodash 4.17.20"],
    ["a component whose PURL has no version", "bare", "npm minimist 1.2.5"],
    ["a PURL with an epoch qualifier", rpm, "Rocky Linux:9 openssl-libs 1:3.0.7-24.el9"],
    ["a PURL of no component", "pkg:npm/axios@1.0.0", "npm axios 1.0.0"],
    ["a link to this document", "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#uuid-1", "Rocky Linux:9 openssl-libs 1:3.0.7-24.el9"],
    ["a link to another document, by PURL", "urn:cdx:00000000-0000-0000-0000-000000000000/1#pkg:npm/lodash@4.17.20", "npm lodash 4.17.20"],
    ["an encoded link", `urn:cdx:00000000-0000-0000-0000-000000000000/1#${encodeURIComponent(rpm)}`, "Rocky Linux:9 openssl-libs 1:3.0.7-24.el9"],
  ])("reads %s", (_, ref, want) => {
    expect(read(ref)).toBe(want)
  })

  it.each([
    ["an id of no component", "uuid-9"],
    ["a component without a PURL", "no-purl"],
    ["this document's id in a link to another", "urn:cdx:00000000-0000-0000-0000-000000000000/1#uuid-1"],
  ])("does not guess at %s", (_, ref) => {
    expect(read(ref)).toBeNull()
  })

  it("leaves an epoch that is already in the version, and a zero one", () => {
    const at = (purl: string) => vexRefResolver({})(purl)?.version
    expect(at("pkg:deb/debian/dmsetup@2:1.02.205-2?epoch=2")).toBe("2:1.02.205-2")
    expect(at("pkg:rpm/rocky/bash@5.1.8-9.el9?epoch=0")).toBe("5.1.8-9.el9")
  })
})

import { describe, it, expect } from "vitest"
import { diffPackages, osReleaseSuccessors, type DiffPackage } from "./package-diff"

type Existing = DiffPackage & { id: string }
type Incoming = DiffPackage & { location?: string }

function existing(id: string, name: string, version: string, ecosystem = "npm"): Existing {
  return { id, name, version, ecosystem }
}

function incoming(name: string, version: string, ecosystem = "npm", location?: string): Incoming {
  return { name, version, ecosystem, location }
}

describe("diffPackages", () => {
  it("puts a package only present in the incoming inventory into toCreate", () => {
    const result = diffPackages<Existing, Incoming>([], [incoming("lodash", "4.17.21")])
    expect(result.toCreate).toEqual([incoming("lodash", "4.17.21")])
    expect(result.toUpdateMeta).toEqual([])
    expect(result.toDelete).toEqual([])
    expect(result.supersededVersions).toEqual([])
  })

  it("pairs a package present in both under the same name/ecosystem/version into toUpdateMeta", () => {
    const ex = existing("id1", "lodash", "4.17.21")
    const inc = incoming("lodash", "4.17.21", "npm", "node_modules/lodash")
    const result = diffPackages([ex], [inc])
    expect(result.toUpdateMeta).toEqual([{ existing: ex, incoming: inc }])
    expect(result.toCreate).toEqual([])
    expect(result.toDelete).toEqual([])
  })

  it("puts a package missing from the incoming inventory into toDelete, with no supersession when the package disappeared outright", () => {
    const ex = existing("id1", "left-pad", "1.3.0")
    const result = diffPackages<Existing, Incoming>([ex], [])
    expect(result.toDelete).toEqual([ex])
    expect(result.supersededVersions).toEqual([])
  })

  it("matches packages on name+ecosystem+version, so the same name at a different version is create+delete, not an update", () => {
    const ex = existing("id1", "lodash", "4.17.20")
    const inc = incoming("lodash", "4.17.21")
    const result = diffPackages([ex], [inc])
    expect(result.toCreate).toEqual([inc])
    expect(result.toDelete).toEqual([ex])
    expect(result.toUpdateMeta).toEqual([])
  })

  it("reports a single-version upgrade as superseded with a successor", () => {
    const ex = existing("id1", "lodash", "4.17.20")
    const inc = incoming("lodash", "4.17.21")
    const result = diffPackages([ex], [inc])
    expect(result.supersededVersions).toEqual([{
      name: "lodash", ecosystem: "npm", version: "4.17.20",
      remainingVersions: ["4.17.21"], successor: "4.17.21",
    }])
  })

  it("leaves successor null when several versions of the package remain after the removal", () => {
    const ex = existing("id1", "lodash", "4.17.19")
    const result = diffPackages(
      [ex],
      [incoming("lodash", "4.17.20"), incoming("lodash", "4.17.21")],
    )
    expect(result.supersededVersions).toEqual([{
      name: "lodash", ecosystem: "npm", version: "4.17.19",
      remainingVersions: ["4.17.20", "4.17.21"], successor: null,
    }])
  })

  it("does not treat packages in different ecosystems as the same supersession group", () => {
    const ex = existing("id1", "request", "1.0.0", "npm")
    const result = diffPackages(
      [ex],
      [incoming("request", "2.0.0", "pypi")],
    )
    expect(result.toDelete).toEqual([ex])
    expect(result.supersededVersions).toEqual([])
  })

  it("keeps toDelete and supersededVersions in sync with a mixed inventory", () => {
    const keep = existing("id1", "kept-pkg", "1.0.0")
    const oldVersion = existing("id2", "upgraded-pkg", "1.0.0")
    const removed = existing("id3", "removed-pkg", "1.0.0")

    const result = diffPackages(
      [keep, oldVersion, removed],
      [incoming("kept-pkg", "1.0.0"), incoming("upgraded-pkg", "2.0.0"), incoming("new-pkg", "1.0.0")],
    )

    expect(result.toCreate.map((p) => p.name)).toEqual(["upgraded-pkg", "new-pkg"])
    expect(result.toUpdateMeta.map((p) => p.existing.name)).toEqual(["kept-pkg"])
    expect(result.toDelete.map((p) => p.name).sort()).toEqual(["removed-pkg", "upgraded-pkg"])
    expect(result.supersededVersions).toEqual([{
      name: "upgraded-pkg", ecosystem: "npm", version: "1.0.0",
      remainingVersions: ["2.0.0"], successor: "2.0.0",
    }])
  })
})

describe("osReleaseSuccessors", () => {
  const pkg = (name: string, version: string, ecosystem: string) => ({ name, version, ecosystem })

  it("finds the package of the same name in the distro's new release", () => {
    const next = pkg("busybox", "1.38.0-r13", "Alpine:v3.25")
    expect(osReleaseSuccessors([next])(pkg("busybox", "1.37.0-r31", "Alpine:v3.24"))).toBe(next)
    const ubuntu = pkg("bash", "5.2.21-2ubuntu4", "Ubuntu:24.04:LTS")
    expect(osReleaseSuccessors([ubuntu])(pkg("bash", "5.1-6ubuntu1", "Ubuntu:22.04:LTS"))).toBe(ubuntu)
  })

  it.each([
    ["another distro", pkg("bash", "5.2", "Debian:12"), [pkg("bash", "5.1", "AlmaLinux:9")]],
    ["a language package of that name", pkg("zlib", "1.3-r1", "Alpine:v3.24"), [pkg("zlib", "1.4.0", "npm")]],
    ["a language package before", pkg("zlib", "1.0.0", "npm"), [pkg("zlib", "1.4-r0", "Alpine:v3.25")]],
    ["a package that is gone", pkg("libssl1.1", "1.1.1w", "Debian:11"), [pkg("libssl3", "3.0.15", "Debian:12")]],
    ["several versions of it", pkg("kernel", "4.18", "AlmaLinux:8"), [pkg("kernel", "5.14.1", "AlmaLinux:9"), pkg("kernel", "5.14.2", "AlmaLinux:9")]],
    ["the old release still installed", pkg("curl", "7", "Debian:12"), [pkg("curl", "8", "Debian:13"), pkg("bash", "5", "Debian:12")]],
    ["an unknown distro", pkg("curl", "7", ""), [pkg("curl", "8", "Debian:13")]],
  ])("names none for %s", (_, old, incoming) => {
    expect(osReleaseSuccessors(incoming)(old)).toBeNull()
  })
})

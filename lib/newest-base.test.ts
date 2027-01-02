import { beforeEach, describe, expect, it, vi } from "vitest"
import { convertCycloneDXToInventory } from "./cyclonedx"
import { batchSearch } from "./heretix-api"
import { parseNewestBase, rebuildOf, searchNewestBase, type NewestBase, type NewestBasePackage } from "./newest-base"

vi.mock("./heretix-api", () => ({ batchSearch: vi.fn() }))
const search = batchSearch as unknown as ReturnType<typeof vi.fn>

const pkg = (p: Partial<NewestBasePackage>): NewestBasePackage => ({ name: "libssl3", installed: "3.0.1", version: "3.0.9", ecosystem: "Debian:12", ...p })
const base = (packages: NewestBasePackage[], left: NewestBase["left"] = null): NewestBase => ({ name: "node:22-slim", built: null, packages, left })
const finding = (externalId: string, aliases: string[] = []) => ({ id: externalId, externalId, aliases })
const alert = (p: object) => ({
  id: "1", packageName: "libssl3", packageVersion: "3.0.1", ecosystem: "Debian:12", sourcePackage: null, fixedVersion: "3.0.5" as string | null,
  fixStatus: null, distroPriority: null, severity: null, cvssScore: null, isKev: false, externalId: "CVE-1", ...p,
})

/** Answers each package with the findings given for "name version". */
function answers(findings: Record<string, ReturnType<typeof finding>[]>, extra: object = {}) {
  search.mockImplementation(async (sent: { package: string; version: string; ecosystem: string }[]) =>
    sent.map((p) => ({ ...p, vulnerabilities: findings[`${p.package} ${p.version}`] ?? [], truncated: false, ...extra })))
}

beforeEach(() => { search.mockReset() })

describe("searchNewestBase", () => {
  it("asks about the newest base's version and keeps what it still has, under every id", async () => {
    answers({ "libssl3 3.0.9": [finding("CVE-2", ["DSA-2"])] })
    const left = await searchNewestBase(base([pkg({ sourcePackage: "openssl", sourceVersion: "3.0.9-1" })]))
    expect(search.mock.calls[0][0]).toEqual([{ package: "libssl3", version: "3.0.9", ecosystem: "Debian:12", sourcePackage: "openssl", sourceVersion: "3.0.9-1" }])
    const rebuild = rebuildOf(base([], left))!
    expect(rebuild.clears(alert({ externalId: "CVE-1" }))).toBe(true)
    expect(rebuild.clears(alert({ externalId: "CVE-2" }))).toBe(false)
    expect(rebuild.clears(alert({ externalId: "DSA-2" }))).toBe(false)
  })

  it("asks for unfixed findings whatever the setting is: one left out would read as cleared", async () => {
    answers({})
    await searchNewestBase(base([pkg({})]))
    expect(search.mock.calls[0][2]).toBeUndefined()
  })

  it("says nothing of a package that could not be judged", async () => {
    answers({}, { truncated: true })
    expect(await searchNewestBase(base([pkg({})]))).toEqual({})

    search.mockImplementation(async (sent: { package: string; version: string }[], onCoverage) => {
      onCoverage([{ ecosystem: "Debian:12", packages: 1 }], [{ package: "Python", version: "3.13.9", reason: "x" }])
      return sent.map((p) => ({ ...p, vulnerabilities: [], truncated: false }))
    })
    const left = await searchNewestBase(base([pkg({}), pkg({ name: "Python", installed: "3.13.1", version: "3.13.9", ecosystem: "product" }), pkg({ name: "x", ecosystem: "generic" })]))
    expect(left).toEqual({})
  })

  it("keeps the findings of both when two packages share a name and version", async () => {
    answers({ "tar 7.5.1": [finding("CVE-9")] })
    const left = await searchNewestBase(base([pkg({ name: "tar", installed: "1", version: "7.5.1", ecosystem: "npm" }), pkg({ name: "tar", installed: "1", version: "2" })]))
    expect(left).toEqual({ '["tar","1"]': ["CVE-9"] })
  })

  it("asks in batches", async () => {
    answers({})
    await searchNewestBase(base(Array.from({ length: 2500 }, (_, i) => pkg({ name: `p${i}` }))))
    expect(search.mock.calls.map((c) => c[0].length)).toEqual([1000, 1000, 500])
  })
})

describe("rebuildOf", () => {
  it("is null until a scan has compared it", () => {
    expect(rebuildOf(null)).toBeNull()
    expect(rebuildOf(base([pkg({})]))).toBeNull()
  })

  it("does not count a finding without a fix, nor one of a package the base does not bring", () => {
    const rebuild = rebuildOf(base([], { '["libssl3","3.0.1"]': [] }))!
    expect(rebuild.clears(alert({ fixedVersion: null }))).toBe(false)
    expect(rebuild.clears(alert({ packageName: "ffmpeg" }))).toBe(false)
    expect(rebuild.clears(alert({ packageVersion: "3.0.2" }))).toBe(false)
  })
})

describe("parseNewestBase", () => {
  it("takes only what it wrote", () => {
    for (const bad of [null, undefined, "x", 1, [], {}, { name: "x" }, { name: 1, packages: [] }]) expect(parseNewestBase(bad)).toBeNull()
    expect(parseNewestBase({ name: "x", packages: [], built: 1, left: "y" })).toEqual({ name: "x", packages: [], built: null, left: null })
  })
})

describe("the SBOM of collect --check-rebuild", () => {
  const prop = (o: Record<string, string>) => Object.entries(o).map(([name, value]) => ({ name, value }))
  const sbom = (type: string, target: Record<string, string>) => ({
    bomFormat: "CycloneDX",
    metadata: { component: { type, name: "app", properties: prop(target) } },
    components: [
      { type: "operating-system", name: "alpine", version: "3.24.1" },
      { type: "library", name: "busybox", version: "1.37.0-r31", purl: "pkg:apk/alpine/busybox@1.37.0-r31?distro=alpine-3.24", properties: prop({ "heretix:source-package": "busybox", "heretix:newest-base-version": "1.38.0-r9", "heretix:newest-base-source-version": "1.38" }) },
      { type: "library", name: "tar", version: "7.4.3", purl: "pkg:npm/tar@7.4.3", properties: prop({ "heretix:newest-base-version": "7.5.1" }) },
      { type: "library", name: "lodash", version: "4.17.20", purl: "pkg:npm/lodash@4.17.20" },
      { type: "library", name: "long", version: "1", purl: "pkg:npm/long@1", properties: prop({ "heretix:newest-base-version": "9".repeat(300) }) },
    ],
  })
  const target = { "heretix:newest-base": "node:22-alpine", "heretix:newest-base-built": "2026-12-16T01:02:03Z", "heretix:newest-base-ecosystem": "Alpine:v3.25" }

  it("gives the packages in the newest base, the OS ones in its own release", () => {
    expect(convertCycloneDXToInventory(sbom("container", target)).newestBase).toEqual({
      name: "node:22-alpine", built: "2026-12-16T01:02:03.000Z", left: null,
      packages: [
        { name: "busybox", installed: "1.37.0-r31", version: "1.38.0-r9", ecosystem: "Alpine:v3.25", sourcePackage: "busybox", sourceVersion: "1.38" },
        { name: "tar", installed: "7.4.3", version: "7.5.1", ecosystem: "npm" },
      ],
    })
  })

  it("gives none for a host, without a name, or with one that is no image name", () => {
    expect(convertCycloneDXToInventory(sbom("operating-system", target)).newestBase).toBeNull()
    expect(convertCycloneDXToInventory(sbom("container", {})).newestBase).toBeNull()
    expect(convertCycloneDXToInventory(sbom("container", { "heretix:newest-base": "x".repeat(300) })).newestBase).toBeNull()
    expect(convertCycloneDXToInventory(sbom("container", { ...target, "heretix:newest-base-built": "never" })).newestBase).toMatchObject({ built: null })
  })
})

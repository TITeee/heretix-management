import { afterAll, beforeEach, describe, expect, it } from "vitest"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { listSoftwarePage, softwareFilterOptions } from "./software-list"
import { parseSoftwareQuery } from "./software-query"

const list = async (params: Record<string, string | string[]> = {}) => listSoftwarePage(parseSoftwareQuery(params))
const names = async (params: Record<string, string | string[]> = {}) => (await list(params)).rows.map((r) => `${r.name} ${r.version} ${r.assetName}`)

describe("listSoftwarePage", () => {
  beforeEach(async () => {
    await resetDb()
    const os = { osId: "x", osVersionId: "1", osName: "x" }
    const pkg = (name: string, version: string, ecosystem: string, sourcePackage?: string) =>
      ({ name, version, rawVersion: version, ecosystem, source: "sbom", deps: [], sourcePackage })
    await prisma.asset.create({ data: { id: "a9", name: "web", hostname: "web", ...os, packages: { create: [
      pkg("libssl3t64", "3.0.13-0ubuntu3.16", "Ubuntu:24.04:LTS", "openssl"),
      pkg("openssl", "3.0.13-0ubuntu3.16", "Ubuntu:24.04:LTS", "openssl"),
      pkg("debug", "4.4.1", "npm"),
      pkg("a-debugger", "1.0", "npm"),
    ] } } })
    await prisma.asset.create({ data: { id: "a2", name: "win", hostname: "win", ...os,
      packages: { create: [pkg("debug", "4.4.2", "npm"), pkg("100%", "1", ""), pkg("1000", "1", "")] },
      installedPrograms: { create: [{ name: "OpenSSL Light", version: "3.5", publisher: "Example", installedFor: ["WIN\\taro"] }] },
    } })
  })
  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("lists packages and programs of every asset by name", async () => {
    const all = await list()
    expect(all).toMatchObject({ total: 8, assets: 2, page: 1 })
    expect(all.rows.map((r) => r.name)).toEqual(["100%", "1000", "a-debugger", "debug", "debug", "libssl3t64", "openssl", "OpenSSL Light"])
    expect(all.rows.at(-1)).toMatchObject({ type: "installed-program", publisher: "Example", installedFor: ["WIN\\taro"], assetId: "a2" })
  })

  it("lists the assets of the same software by name", async () => {
    await prisma.asset.create({ data: { id: "z", name: "alpha", hostname: "alpha", osId: "x", osVersionId: "1", osName: "x",
      installedPrograms: { create: [{ name: "OpenSSL Light", version: "3.5" }] } } })
    expect(await names({ type: "installed-program" })).toEqual(["OpenSSL Light 3.5 alpha", "OpenSSL Light 3.5 win"])
  })

  it("sorts by each column, both ways", async () => {
    const sorted = async (sort: string, dir: string) => (await list({ sort, dir })).rows
    await prisma.installedProgram.createMany({ data: ["10.0", "9.0", "", "20231201123456"].map((version) => ({ assetId: "a2", name: "Tool", version })) })
    const tools = async (dir: string) => (await list({ q: "tool", sort: "version", dir })).rows.map((r) => r.version)
    expect(await tools("asc")).toEqual(["", "9.0", "10.0", "20231201123456"])
    expect(await tools("desc")).toEqual(["20231201123456", "10.0", "9.0", ""])
    expect((await sorted("name", "desc"))[0].name).toBe("Tool")
    expect((await sorted("asset", "asc"))[0].assetName).toBe("web")
    expect((await sorted("asset", "desc"))[0].assetName).toBe("win")
    expect([...new Set((await sorted("type", "asc")).map((r) => r.type))]).toEqual(["installed-program", "npm", "", "Ubuntu:24.04:LTS"])
    // Example (a publisher), openssl (a source package), then the rows without details.
    expect((await sorted("details", "asc")).slice(0, 2).map((r) => r.name)).toEqual(["OpenSSL Light", "libssl3t64"])
    expect((await sorted("details", "desc")).slice(0, 2).map((r) => r.name)).toEqual(["libssl3t64", "OpenSSL Light"])
    // A chosen column wins over exact matches first.
    expect(await names({ q: "debug", sort: "name", dir: "asc" })).toEqual(["a-debugger 1.0 web", "debug 4.4.1 web", "debug 4.4.2 win"])
  })

  it("counts the open alerts of each package, and none for a program", async () => {
    const alert = (packageVersion: string, externalId: string, severity: string, status = "open") =>
      ({ assetId: packageVersion === "4.4.2" ? "a2" : "a9", packageName: "debug", packageVersion, ecosystem: "npm", externalId, severity, status, sources: [] })
    await prisma.alert.createMany({ data: [
      alert("4.4.2", "CVE-1", "CRITICAL"), alert("4.4.1", "CVE-1", "HIGH", "in_progress"), alert("4.4.1", "CVE-2", "HIGH"), alert("4.4.1", "CVE-3", "CRITICAL", "resolved"),
    ] })
    const byAlerts = async (dir: string) => (await list({ sort: "alerts", dir })).rows
    const worst = await byAlerts("desc")
    expect(worst.slice(0, 2).map((r) => [r.version, r.alerts])).toEqual([
      ["4.4.2", { critical: 1, high: 0, medium: 0, low: 0, na: 0 }],
      ["4.4.1", { critical: 0, high: 2, medium: 0, low: 0, na: 0 }],
    ])
    expect(worst[2].alerts).toEqual({ critical: 0, high: 0, medium: 0, low: 0, na: 0 })
    expect(worst.at(-1)).toMatchObject({ name: "OpenSSL Light", alerts: null })
    expect((await byAlerts("asc")).slice(-3).map((r) => r.version)).toEqual(["4.4.1", "4.4.2", "3.5"])
  })

  it("shows, filters and sorts by the tags of the asset and of the package", async () => {
    await prisma.tag.create({ data: { id: "prod", name: "Prod", type: "asset", color: "#112233", assetTags: { create: { assetId: "a9" } } } })
    await prisma.tag.create({ data: { id: "crit", name: "Crit", type: "package", packageTags: { create: [{ packageName: "debug" }, { packageName: "OpenSSL Light" }] } } })
    const tagged = (await list({ tag: ["prod", "crit"] })).rows
    expect(tagged.map((r) => [r.name, r.assetName, r.tags.map((t) => t.name).join()])).toEqual([
      ["a-debugger", "web", "Prod"], ["debug", "web", "Crit,Prod"], ["debug", "win", "Crit"], ["libssl3t64", "web", "Prod"], ["openssl", "web", "Prod"],
    ])
    expect(tagged[0].tags[0]).toEqual({ id: "prod", name: "Prod", color: "#112233", isDefault: false })
    // A package's tag is not for a program that happens to have the name.
    expect(await names({ tag: "crit" })).toEqual(["debug 4.4.1 web", "debug 4.4.2 win"])
    expect((await list({ tag: "gone" })).total).toBe(0)
    const firstTags = async (dir: string) => (await list({ sort: "tags", dir })).rows.map((r) => r.tags[0]?.name ?? "")
    expect(await firstTags("asc")).toEqual(["Crit", "Crit", "Prod", "Prod", "Prod", "", "", ""])
    expect(await firstTags("desc")).toEqual(["Prod", "Prod", "Prod", "Crit", "Crit", "", "", ""])
  })

  it("puts the exact name first, then its source package", async () => {
    expect(await names({ q: "OPENSSL" })).toEqual([
      "openssl 3.0.13-0ubuntu3.16 web", "libssl3t64 3.0.13-0ubuntu3.16 web", "OpenSSL Light 3.5 win",
    ])
    expect(await names({ q: "debug" })).toEqual(["debug 4.4.1 web", "debug 4.4.2 win", "a-debugger 1.0 web"])
  })

  it("narrows by version, type, asset and publisher", async () => {
    expect(await names({ q: "debug", version: "4.4.2" })).toEqual(["debug 4.4.2 win"])
    expect(await names({ type: "installed-program" })).toEqual(["OpenSSL Light 3.5 win"])
    expect(await names({ type: "" })).toHaveLength(2)
    expect((await list({ type: ["npm", "installed-program"], asset: "a2" })).total).toBe(2)
    expect(await names({ q: "example" })).toEqual(["OpenSSL Light 3.5 win"])
  })

  it("searches wildcards and quotes as they are", async () => {
    expect(await names({ q: "100%" })).toEqual(["100% 1 win"])
    expect(await list({ q: "'; --" })).toMatchObject({ total: 0, assets: 0, page: 1, rows: [] })
  })

  it("pages, and shows the last page for one past the end", async () => {
    await prisma.installedProgram.createMany({ data: Array.from({ length: 12 }, (_, i) => ({ assetId: "a2", name: `p${String(i).padStart(2, "0")}`, version: "" })) })
    const pages = await Promise.all(["1", "2", "9"].map((page) => list({ size: "10", page })))
    expect(pages.map((p) => p.page)).toEqual([1, 2, 2])
    expect(new Set([...pages[0].rows, ...pages[1].rows].map((r) => r.id)).size).toBe(20)
  })

  it("offers the types in use and every asset", async () => {
    await prisma.tag.create({ data: { id: "t", name: "Prod", type: "asset" } })
    const { types, assets, tags } = await softwareFilterOptions()
    expect(types).toHaveLength(4)
    expect(new Set(types)).toEqual(new Set(["", "npm", "Ubuntu:24.04:LTS", "installed-program"]))
    expect(tags).toEqual([{ id: "t", name: "Prod" }])
    expect(assets).toEqual([{ id: "a9", name: "web" }, { id: "a2", name: "win" }])
  })
})

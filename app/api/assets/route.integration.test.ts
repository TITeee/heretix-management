import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { auth } from "@/lib/auth"
import { GET, POST } from "./route"

// The scan an import starts has its own test (lib/scan-after-import.integration.test.ts).
vi.mock("@/lib/scan-after-import", () => ({ queueScanAfterImport: vi.fn().mockResolvedValue({ queued: true }) }))
vi.mock("@/lib/auth", () => ({
  auth: vi.fn().mockResolvedValue({ user: { id: "u1", email: "test@example.com", name: "Test User", role: "admin" } }),
}))

const mockedAuth = auth as unknown as ReturnType<typeof vi.fn>

function getRequest(query = "") {
  return new NextRequest(`http://localhost/api/assets${query ? `?${query}` : ""}`)
}

function postRequest(body: unknown) {
  return new NextRequest("http://localhost/api/assets", { method: "POST", body: JSON.stringify(body) })
}

describe("GET /api/assets", () => {
  beforeEach(async () => {
    await resetDb()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("rejects an unauthenticated request", async () => {
    mockedAuth.mockResolvedValueOnce(null)
    const res = await GET(getRequest())
    expect(res.status).toBe(401)
  })

  it("filters by name or hostname, case-insensitively", async () => {
    await prisma.asset.create({ data: { name: "Web Server", hostname: "web-01", osId: "u", osVersionId: "1", osName: "u" } })
    await prisma.asset.create({ data: { name: "DB Server", hostname: "db-01", osId: "u", osVersionId: "1", osName: "u" } })

    const res = await GET(getRequest("search=web"))
    const body = await res.json()
    expect(body).toHaveLength(1)
    expect(body[0].hostname).toBe("web-01")
  })

  it("takes %, _ and a backslash in the search as the characters they are", async () => {
    const make = (name: string, hostname: string) =>
      prisma.asset.create({ data: { name, hostname, osId: "u", osVersionId: "1", osName: "u" } })
    await make("disk 100% full", "pct-host")
    await make("disk 1000 full", "other-host")
    await make("a_b", "under-host")
    await make("axb", "plain-host")
    await make("path", "C:\\srv")
    const hostnames = async (search: string) => (await (await GET(getRequest(`search=${encodeURIComponent(search)}`))).json()).map((a: { hostname: string }) => a.hostname)
    expect(await hostnames("100%")).toEqual(["pct-host"])
    expect(await hostnames("%")).toEqual(["pct-host"])
    expect(await hostnames("a_b")).toEqual(["under-host"])
    expect(await hostnames("C:\\")).toEqual(["C:\\srv"])
  })

  it("respects the limit param", async () => {
    for (let i = 0; i < 3; i++) {
      await prisma.asset.create({ data: { name: `h${i}`, hostname: `h${i}`, osId: "u", osVersionId: "1", osName: "u" } })
    }
    const res = await GET(getRequest("limit=2"))
    expect(await res.json()).toHaveLength(2)
  })
})

describe("POST /api/assets — manual creation", () => {
  beforeEach(async () => {
    await resetDb()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("creates a manual asset and records an audit log entry", async () => {
    const res = await POST(postRequest({ hostname: "manual-1", name: "Manual Box" }))
    expect(res.status).toBe(201)
    const body = await res.json()
    expect(body.hostname).toBe("manual-1")
    expect(body.assetType).toBe("host")

    const logs = await prisma.auditLog.findMany({ where: { action: "asset_created" } })
    expect(logs).toHaveLength(1)
    expect(logs[0].userEmail).toBe("test@example.com")
  })

  it("requires a hostname", async () => {
    const res = await POST(postRequest({ name: "No Hostname" }))
    expect(res.status).toBe(400)
  })

  it("rejects a duplicate hostname", async () => {
    await prisma.asset.create({ data: { name: "x", hostname: "dup-1", osId: "u", osVersionId: "1", osName: "u" } })
    const res = await POST(postRequest({ hostname: "dup-1" }))
    expect(res.status).toBe(409)
  })
})

describe("POST /api/assets — CycloneDX import", () => {
  beforeEach(async () => {
    await resetDb()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("parses packages from a CycloneDX BOM: scoped npm, an OS package via its distro qualifier, filters non-package components and duplicates, and resolves direct/transitive deps", async () => {
    const bom = {
      bomFormat: "CycloneDX",
      metadata: {
        component: { "bom-ref": "root", name: "cdx-host", version: "1.0", type: "application" },
        timestamp: "2026-01-01T00:00:00Z",
        tools: [{ name: "syft", version: "1.0.0" }],
      },
      components: [
        { "bom-ref": "pkg:npm/lodash@4.17.21", type: "library", name: "lodash", version: "4.17.21", purl: "pkg:npm/lodash@4.17.21" },
        { "bom-ref": "pkg:npm/%40babel/core@7.20.0", type: "library", name: "core", version: "7.20.0", purl: "pkg:npm/%40babel/core@7.20.0" },
        { "bom-ref": "pkg:apk/alpine/curl@8.0.0?distro=alpine-3.18", type: "library", name: "curl", version: "8.0.0", purl: "pkg:apk/alpine/curl@8.0.0?distro=alpine-3.18" },
        { "bom-ref": "file-1", type: "file", name: "some-file" },
        { "bom-ref": "no-purl-no-version", type: "library", name: "mystery" },
        { "bom-ref": "dup-ref", type: "library", name: "lodash-dup", version: "4.17.21", purl: "pkg:npm/lodash@4.17.21" },
      ],
      dependencies: [
        { ref: "root", dependsOn: ["pkg:npm/lodash@4.17.21"] },
        { ref: "pkg:npm/lodash@4.17.21", dependsOn: ["pkg:npm/%40babel/core@7.20.0"] },
      ],
    }

    const res = await POST(postRequest(bom))
    expect(res.status).toBe(201)
    const asset = await res.json()
    expect(asset.sbomTool).toBe("syft 1.0.0")

    const packages = await prisma.package.findMany({ where: { assetId: asset.id } })
    // "file" (non-package type), "mystery" (no purl/version), and the duplicate
    // lodash purl are all excluded — only 3 distinct packages should land.
    expect(packages).toHaveLength(3)

    const lodash = packages.find((p) => p.name === "lodash")!
    expect(lodash).toMatchObject({ version: "4.17.21", ecosystem: "npm", direct: true })
    expect(lodash.deps).toEqual(["pkg:npm/%40babel/core@7.20.0"])

    const babel = packages.find((p) => p.name === "@babel/core")!
    expect(babel).toMatchObject({ version: "7.20.0", ecosystem: "npm", direct: false })

    const curl = packages.find((p) => p.name === "curl")!
    expect(curl).toMatchObject({ version: "8.0.0", ecosystem: "Alpine:v3.18" })
  })

  it("keeps when the packages were collected, on the first import and on the next", async () => {
    const bom = (timestamp?: string) => ({
      bomFormat: "CycloneDX",
      metadata: { component: { "bom-ref": "root", name: "dated-host", version: "1.0", type: "application" }, ...(timestamp ? { timestamp } : {}) },
      components: [{ "bom-ref": "a", type: "library", name: "lodash", version: "4.17.21", purl: "pkg:npm/lodash@4.17.21" }],
    })
    const load = () => prisma.asset.findUniqueOrThrow({ where: { hostname: "dated-host" } })
    await POST(postRequest(bom("2026-01-01T00:00:00Z")))
    expect((await load()).inventoryAt?.toISOString()).toBe("2026-01-01T00:00:00.000Z")

    await POST(postRequest(bom("2026-02-01T00:00:00Z")))
    expect((await load()).inventoryAt?.toISOString()).toBe("2026-02-01T00:00:00.000Z")
    // An SBOM without a timestamp replaces the packages, so the earlier time no longer holds.
    await POST(postRequest(bom()))
    expect((await load()).inventoryAt).toBeNull()
    // One that is no date is the same, and does not fail the import.
    await POST(postRequest(bom("2026-02-01T00:00:00Z")))
    expect((await POST(postRequest(bom("not a date")))).status).toBe(200)
    expect((await load()).inventoryAt).toBeNull()
  })

  it("reads heretix-cli's heretix:category property for a non-runtime OS package, alongside scope=excluded", async () => {
    const bom = {
      bomFormat: "CycloneDX",
      metadata: {
        component: { "bom-ref": "root", name: "cdx-host", version: "1.0", type: "container" },
        timestamp: "2026-01-01T00:00:00Z",
      },
      components: [
        {
          "bom-ref": "linux-libc-dev", type: "library", name: "linux-libc-dev", version: "6.12.107-1",
          purl: "pkg:deb/debian/linux-libc-dev@6.12.107-1?distro=debian-13", scope: "excluded",
          properties: [{ name: "heretix:category", value: "kernel" }],
        },
        {
          "bom-ref": "curl", type: "library", name: "curl", version: "8.14.1",
          purl: "pkg:deb/debian/curl@8.14.1?distro=debian-13",
        },
      ],
    }

    const res = await POST(postRequest(bom))
    expect(res.status).toBe(201)
    const asset = await res.json()

    const packages = await prisma.package.findMany({ where: { assetId: asset.id } })
    const kernelPkg = packages.find((p) => p.name === "linux-libc-dev")!
    expect(kernelPkg.scope).toBe("excluded")
    expect(kernelPkg.category).toBe("kernel")

    const curl = packages.find((p) => p.name === "curl")!
    expect(curl.scope).toBeNull()
    expect(curl.category).toBeNull()
  })
})

describe("POST /api/assets — source version", () => {
  beforeEach(async () => {
    await resetDb()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  const bomWith = (sourceVersion: string | null) => ({
    bomFormat: "CycloneDX",
    metadata: { component: { "bom-ref": "root", name: "deb-host", version: "1.0", type: "container" } },
    components: [{
      "bom-ref": "dmsetup", type: "library", name: "dmsetup", version: "2:1.02.205-2",
      purl: "pkg:deb/debian/dmsetup@2:1.02.205-2?distro=debian-13",
      properties: [
        { name: "heretix:source-package", value: "lvm2" },
        ...(sourceVersion ? [{ name: "heretix:source-version", value: sourceVersion }] : []),
      ],
    }],
  })

  it("stores heretix-cli's source version, and updates it on a re-import of the same package", async () => {
    // An SBOM from a heretix-cli that predates the property: nothing to store.
    const first = await (await POST(postRequest(bomWith(null)))).json()
    expect((await prisma.package.findFirstOrThrow({ where: { assetId: first.id } })).sourceVersion).toBeNull()

    const res = await POST(postRequest(bomWith("2.03.31-2")))
    expect(res.status).toBeLessThan(300)
    const pkg = await prisma.package.findFirstOrThrow({ where: { assetId: first.id, name: "dmsetup" } })
    expect(pkg).toMatchObject({ sourcePackage: "lvm2", sourceVersion: "2.03.31-2" })
  })
})

describe("POST /api/assets — re-import diff", () => {
  beforeEach(async () => {
    await resetDb()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  type Component = { name: string; version: string; license?: string }
  function bom(hostname: string, components: Component[]) {
    return {
      bomFormat: "CycloneDX",
      metadata: { component: { "bom-ref": "root", type: "operating-system", name: hostname } },
      components: components.map((c) => ({
        "bom-ref": c.name, type: "library", name: c.name, version: c.version, purl: `pkg:npm/${c.name}@${c.version}`,
        ...(c.license && { licenses: [{ license: { id: c.license } }] }),
      })),
    }
  }

  it("diffs a re-import against the existing asset: upgrades carry their open alerts forward, plain removals do not, and package history records both", async () => {
    const first = await POST(postRequest({
      inventory: bom("host-2", [{ name: "lodash", version: "4.17.21" }, { name: "express", version: "4.18.0" }]),
    }))
    expect(first.status).toBe(201)
    const asset = await first.json()

    const alert = await prisma.alert.create({
      data: {
        assetId: asset.id, packageName: "lodash", packageVersion: "4.17.21", ecosystem: "npm",
        externalId: "CVE-2026-1111", sources: ["osv"], status: "open",
      },
    })

    const second = await POST(postRequest({
      inventory: bom("host-2", [{ name: "lodash", version: "4.17.22" }]),
    }))
    expect(second.status).toBe(200)
    const body = await second.json()
    expect(body.updated).toBe(true)

    const carriedAlert = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(carriedAlert.packageVersion).toBe("4.17.22")

    const alertEvents = await prisma.alertEvent.findMany({ where: { alertId: alert.id } })
    expect(alertEvents.map((e) => e.type)).toEqual(["package_changed"])

    const remainingPackages = await prisma.package.findMany({ where: { assetId: asset.id } })
    expect(remainingPackages).toHaveLength(1)
    expect(remainingPackages[0]).toMatchObject({ name: "lodash", version: "4.17.22" })

    const history = await prisma.packageHistory.findMany({ where: { assetId: asset.id } })
    expect(history).toHaveLength(3)
    expect(history.filter((h) => h.action === "removed").map((h) => h.packageName).sort()).toEqual(["express", "lodash"])
    expect(history.filter((h) => h.action === "added").map((h) => h.packageName)).toEqual(["lodash"])
  })

  it("keeps the display name on a re-import without one, and renames only when given a name", async () => {
    const inventory = bom("host-4", [{ name: "lodash", version: "4.17.21" }])
    const asset = await (await POST(postRequest({ name: "Billing API", inventory }))).json()

    await POST(postRequest({ inventory }))
    await POST(postRequest({ name: "  ", inventory }))
    expect((await prisma.asset.findUniqueOrThrow({ where: { id: asset.id } })).name).toBe("Billing API")

    await POST(postRequest({ name: "Billing API v2", inventory }))
    expect((await prisma.asset.findUniqueOrThrow({ where: { id: asset.id } })).name).toBe("Billing API v2")
  })

  it("stores a component's license, and a re-import fills it in on an unchanged package", async () => {
    const first = await POST(postRequest({ inventory: bom("host-3", [{ name: "lodash", version: "4.17.21" }]) }))
    const asset = await first.json()
    expect((await prisma.package.findFirstOrThrow({ where: { assetId: asset.id } })).licenses).toEqual([])

    await POST(postRequest({ inventory: bom("host-3", [{ name: "lodash", version: "4.17.21", license: "MIT" }]) }))
    expect((await prisma.package.findFirstOrThrow({ where: { assetId: asset.id } })).licenses).toEqual(["MIT"])
  })

  it("rejects the inventory.json of older heretix-cli versions, and creates nothing", async () => {
    const res = await POST(postRequest({
      inventory: {
        hostname: "host-5",
        packages: [{ name: "lodash", version: "4.17.21", rawVersion: "4.17.21", ecosystem: "npm", source: "sbom", license: "MIT" }],
      },
    }))
    expect(res.status).toBe(400)
    expect((await res.json()).error).toMatch(/CycloneDX/)
    expect(await prisma.asset.count()).toBe(0)
  })
})

describe("POST /api/assets — hostname override", () => {
  beforeEach(async () => {
    await resetDb()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  // Trivy names an image with its tag, so each tag's SBOM carries a different name.
  function trivyBom(tag: string, lodashVersion: string) {
    return {
      bomFormat: "CycloneDX",
      metadata: { component: { "bom-ref": "root", type: "container", name: `myapp:${tag}` } },
      components: [
        { "bom-ref": "l", type: "library", name: "lodash", version: lodashVersion, purl: `pkg:npm/lodash@${lodashVersion}` },
      ],
    }
  }

  it("tracks one image across tags as the same asset when given a fixed hostname", async () => {
    const first = await POST(postRequest({ hostname: "myapp", inventory: trivyBom("1.0", "4.17.20") }))
    expect(first.status).toBe(201)
    const asset = await first.json()
    expect(asset).toMatchObject({ hostname: "myapp", name: "myapp" })

    const second = await POST(postRequest({ hostname: "myapp", inventory: trivyBom("1.1", "4.17.21") }))
    expect(second.status).toBe(200)
    expect(await second.json()).toMatchObject({ id: asset.id, updated: true })

    expect(await prisma.asset.count()).toBe(1)
    const packages = await prisma.package.findMany({ where: { assetId: asset.id } })
    expect(packages.map((p) => p.version)).toEqual(["4.17.21"])
  })

  it("uses the name in the file when no override is given, or a blank one", async () => {
    await POST(postRequest({ inventory: trivyBom("1.0", "4.17.20") }))
    await POST(postRequest({ hostname: "  ", inventory: trivyBom("1.1", "4.17.21") }))
    const hostnames = (await prisma.asset.findMany({ orderBy: { hostname: "asc" } })).map((a) => a.hostname)
    expect(hostnames).toEqual(["myapp:1.0", "myapp:1.1"])
  })

  it("applies the override to a dry run, and reports the hostname it resolved to", async () => {
    const res = await POST(postRequest({ hostname: "myapp", inventory: trivyBom("1.0", "4.17.20"), dryRun: true }))
    expect(await res.json()).toEqual({ hostname: "myapp", existing: null })

    await POST(postRequest({ hostname: "myapp", inventory: trivyBom("1.0", "4.17.20") }))
    const preview = await (await POST(postRequest({ hostname: "myapp", inventory: trivyBom("1.1", "4.17.21"), dryRun: true }))).json()
    expect(preview).toMatchObject({ hostname: "myapp", existing: { hostname: "myapp" }, diff: { added: 1, removed: 1, superseded: 1 } })
  })
})

import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { batchSearch } from "@/lib/heretix-api"
import { scanAsset } from "@/lib/scan"
import { POST } from "./route"

// An import of an SBOM taken after the OS moved to another release, and the scan after it.
vi.mock("@/lib/scan-after-import", () => ({ queueScanAfterImport: vi.fn().mockResolvedValue({ queued: true }) }))
vi.mock("@/lib/auth", () => ({
  auth: vi.fn().mockResolvedValue({ user: { id: "u1", email: "test@example.com", name: "Test User", role: "admin" } }),
}))
vi.mock("@/lib/heretix-api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/heretix-api")>("@/lib/heretix-api")
  return { ...actual, batchSearch: vi.fn(), getSourceStatus: vi.fn().mockResolvedValue(null) }
})
vi.mock("@/lib/slack", () => ({
  notifySlackIfNeeded: vi.fn().mockResolvedValue(undefined),
}))

const mockedBatchSearch = vi.mocked(batchSearch)

type Pkg = [name: string, version: string]

function sbom(os: [id: string, version: string], packages: Pkg[], type = "apk") {
  return {
    bomFormat: "CycloneDX", specVersion: "1.5",
    metadata: { component: { type: "container", name: "app:latest", properties: [
      { name: "heretix:os-id", value: os[0] }, { name: "heretix:os-version-id", value: os[1] },
    ] } },
    components: packages.map(([name, version]) => ({
      type: "library", name, version, purl: `pkg:${type}/${os[0]}/${name}@${version}?distro=${os[0]}-${os[1]}`,
    })),
  }
}

async function post(inventory: unknown, extra: object = {}) {
  const res = await POST(new NextRequest("http://localhost/api/assets", { method: "POST", body: JSON.stringify({ inventory, ...extra }) }))
  expect(res.status).toBeLessThan(300)
  return res.json()
}

function alert(assetId: string, [packageName, packageVersion]: Pkg, externalId: string, extra: object = {}) {
  return prisma.alert.create({
    data: { assetId, packageName, packageVersion, ecosystem: "Alpine:v3.24", externalId, sources: ["osv"], status: "open", ...extra },
  })
}

const get = (id: string) => prisma.alert.findUnique({ where: { id } })

/** heretix-api answers for every package, with the given findings by package name. */
function answer(findings: Record<string, string[]> = {}, noData: string[] = []) {
  mockedBatchSearch.mockImplementation(async (packages, onNoData) => {
    if (noData.length > 0) onNoData?.(noData.map((ecosystem) => ({ ecosystem, packages: 1 })), [])
    return packages.map((p) => ({
      package: p.package, version: p.version, ecosystem: p.ecosystem,
      vulnerabilities: (findings[p.package] ?? []).map((id) => ({
        id, externalId: id, source: "osv", sources: ["osv"], severity: "HIGH", cvssScore: 7.5, cvssVector: null, summary: null,
        publishedAt: null, approximateMatch: false, isKev: false, epssScore: null, epssPercentile: null, fixedVersion: null,
      })),
    })) as never
  })
}

const OLD = sbom(["alpine", "3.24.1"], [["busybox", "1.37.0-r31"], ["zlib", "1.3.2-r1"]])
const NEW = sbom(["alpine", "3.25.1"], [["busybox", "1.38.0-r13"], ["zlib", "1.4-r0"]])

describe("importing an SBOM of the same system on another OS release", () => {
  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset()
  })
  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("closes what the new release fixed at once, many alerts included, and keeps the rest with their history", async () => {
    const { id } = await post(OLD)
    // More than the safety stop lets go when nothing about the packages changed.
    const fixed = await Promise.all(Array.from({ length: 15 }, (_, i) => alert(id, ["busybox", "1.37.0-r31"], `CVE-2026-10${10 + i}`)))
    const still = await alert(id, ["zlib", "1.3.2-r1"], "CVE-2026-2000", { status: "in_progress", notes: "asked the vendor" })

    await post(NEW)
    expect(await get(still.id)).toMatchObject({ packageVersion: "1.4-r0", ecosystem: "Alpine:v3.25" })
    answer({ zlib: ["CVE-2026-2000"] })
    const result = await scanAsset(id)

    expect(result).toMatchObject({ resolvedAlerts: 15, heldAlerts: 0, newAlerts: 0 })
    expect(await get(fixed[0].id)).toMatchObject({ status: "resolved", resolveReason: "Auto-resolved: no longer detected after the package was updated" })
    expect(await get(still.id)).toMatchObject({ status: "in_progress", notes: "asked the vendor" })
  })

  it("closes nothing while heretix-api has no data for the new release", async () => {
    const { id } = await post(OLD)
    const a = await alert(id, ["busybox", "1.37.0-r31"], "CVE-2026-1001")
    await post(NEW)
    answer({}, ["Alpine:v3.25"])
    expect((await scanAsset(id)).resolvedAlerts).toBe(0)
    expect(await get(a.id)).toMatchObject({ status: "open", missingSince: null })
  })

  it("picks up alerts an earlier import left behind, when the same SBOM is imported again", async () => {
    const { id } = await post(NEW)
    const left = await alert(id, ["busybox", "1.37.0-r31"], "CVE-2026-1001")
    const twice = await alert(id, ["zlib", "1.3.2-r1"], "CVE-2026-1002")
    // Raised again on the new release and set aside there by a person.
    const decided = await alert(id, ["zlib", "1.4-r0"], "CVE-2026-1002", { ecosystem: "Alpine:v3.25", status: "ignored" })

    await post(NEW)
    answer({ zlib: ["CVE-2026-1002"] })
    await scanAsset(id)
    expect(await get(left.id)).toMatchObject({ status: "resolved" })
    expect(await get(twice.id)).toBeNull()
    expect(await get(decided.id)).toMatchObject({ status: "ignored" })
  })

  it("counts a package that has the same version in both releases as changed", async () => {
    const { id } = await post(OLD)
    const a = await alert(id, ["zlib", "1.3.2-r1"], "CVE-2026-1001")
    await post(sbom(["alpine", "3.25.1"], [["zlib", "1.3.2-r1"]]))
    answer()
    await scanAsset(id)
    expect(await get(a.id)).toMatchObject({ status: "resolved", ecosystem: "Alpine:v3.25" })
  })

  it("does not move alerts on an import that changes nothing, whatever ecosystem they name", async () => {
    const { id } = await post(NEW)
    const a = await alert(id, ["zlib", "1.4-r0"], "CVE-2026-1001")
    await post(NEW)
    expect(await get(a.id)).toMatchObject({ ecosystem: "Alpine:v3.24" })
    expect(await prisma.alertEvent.count({ where: { alertId: a.id } })).toBe(0)
  })

  it("leaves alerts alone for another distro, a package that is gone, one added by hand, and a preview", async () => {
    const { id } = await post(OLD)
    const a = await alert(id, ["busybox", "1.37.0-r31"], "CVE-2026-1001")
    const gone = await alert(id, ["libgone", "1.0-r0"], "CVE-2026-1002")
    await prisma.package.create({ data: { assetId: id, name: "zlib", version: "1.2.0-r0", rawVersion: "1.2.0-r0", ecosystem: "Alpine:v3.24", source: "manual", deps: [] } })
    const byHand = await alert(id, ["zlib", "1.2.0-r0"], "CVE-2026-1003")

    await post(NEW, { dryRun: true })
    expect(await get(a.id)).toMatchObject({ packageVersion: "1.37.0-r31" })

    // An SBOM of another system sent under this name: its packages say nothing about these.
    await post(sbom(["debian", "13"], [["busybox", "1:1.37.0-6"], ["zlib", "1.3"]], "deb"))
    expect(await get(a.id)).toMatchObject({ packageVersion: "1.37.0-r31", ecosystem: "Alpine:v3.24" })

    await post(NEW)
    answer()
    await scanAsset(id)
    expect(await get(gone.id)).toMatchObject({ status: "open", packageVersion: "1.0-r0" })
    expect(await get(byHand.id)).toMatchObject({ packageVersion: "1.2.0-r0" })
  })
})

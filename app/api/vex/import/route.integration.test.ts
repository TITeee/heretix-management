import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import type { Prisma } from "@prisma/client"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { auth } from "@/lib/auth"
import { GET } from "../route"
import { POST } from "./route"

vi.mock("@/lib/auth", () => ({
  auth: vi.fn().mockResolvedValue({ user: { id: "u1", email: "test@example.com", name: "Test", role: "admin" } }),
}))

const mockedAuth = auth as unknown as ReturnType<typeof vi.fn>

function importRequest(assetId: string, body: unknown) {
  return new NextRequest(`http://localhost/api/vex/import?assetId=${assetId}`, {
    method: "POST",
    body: JSON.stringify(body),
  })
}

async function createAssetWithAlert(overrides: Partial<Prisma.AlertUncheckedCreateInput> = {}) {
  const asset = await prisma.asset.create({
    data: { name: "host-1", hostname: "host-1", osId: "ubuntu", osVersionId: "22.04", osName: "Ubuntu 22.04" },
  })
  const alert = await prisma.alert.create({
    data: {
      assetId: asset.id,
      packageName: "lodash",
      packageVersion: "4.17.20",
      ecosystem: "npm",
      externalId: "CVE-2026-1111",
      sources: ["osv"],
      status: "open",
      ...overrides,
    },
  })
  return { asset, alert }
}

describe("POST /api/vex/import", () => {
  beforeEach(async () => {
    await resetDb()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("rejects an unauthenticated request", async () => {
    mockedAuth.mockResolvedValueOnce(null)
    const res = await POST(importRequest("asset-1", { bomFormat: "CycloneDX", vulnerabilities: [] }))
    expect(res.status).toBe(401)
  })

  it("requires an assetId query param", async () => {
    const req = new NextRequest("http://localhost/api/vex/import", {
      method: "POST",
      body: JSON.stringify({ bomFormat: "CycloneDX", vulnerabilities: [] }),
    })
    const res = await POST(req)
    expect(res.status).toBe(400)
  })

  it("rejects a non-CycloneDX document", async () => {
    const res = await POST(importRequest("asset-1", { bomFormat: "SPDX", vulnerabilities: [] }))
    expect(res.status).toBe(400)
  })

  it("marks an alert ignored with not_affected when a justification is present", async () => {
    const { asset, alert } = await createAssetWithAlert()

    const res = await POST(importRequest(asset.id, {
      bomFormat: "CycloneDX",
      serialNumber: "urn:uuid:test",
      vulnerabilities: [{
        id: "CVE-2026-1111",
        affects: [{ ref: "pkg:npm/lodash@4.17.20" }],
        analysis: { state: "not_affected", justification: "code_not_present" },
      }],
    }))

    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ applied: 1, skipped: 0, notFound: 0, unsupportedRange: 0 })

    const updated = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(updated.status).toBe("ignored")
    expect(updated.ignoreReason).toBe("not_affected")
    expect(updated.vexJustification).toBe("code_not_present")

    const events = await prisma.alertEvent.findMany({ where: { alertId: alert.id } })
    expect(events).toHaveLength(1)
    expect(events[0].type).toBe("vex_imported")
  })

  const statement = (analysis: object, id = "CVE-2026-1111") => ({ id, affects: [{ ref: "pkg:npm/lodash@4.17.20" }], analysis })

  it("records who imported the document, in the audit log and on the timeline", async () => {
    const { asset, alert } = await createAssetWithAlert()
    const document = {
      bomFormat: "CycloneDX", serialNumber: "urn:uuid:test",
      vulnerabilities: [statement({ state: "false_positive" }), statement({ state: "false_positive" }, "CVE-2026-9999")],
    }
    await POST(importRequest(asset.id, document))

    const logs = await prisma.auditLog.findMany()
    expect(logs).toHaveLength(1)
    expect(logs[0]).toMatchObject({
      userId: "u1", userEmail: "test@example.com", action: "vex_imported", target: "host-1",
      detail: "Document urn:uuid:test: 1 applied, 0 skipped, 1 not found, 0 with an unsupported version range",
    })
    const event = await prisma.alertEvent.findFirstOrThrow({ where: { alertId: alert.id } })
    expect(event.data).toMatchObject({ userName: "Test" })

    // Imported again: nothing changes, so nothing is recorded.
    await POST(importRequest(asset.id, document))
    expect(await prisma.auditLog.count()).toBe(1)
  })

  it("records what was applied before a broken entry stopped the import", async () => {
    const { asset } = await createAssetWithAlert()
    const res = await POST(importRequest(asset.id, { bomFormat: "CycloneDX", vulnerabilities: [statement({ state: "false_positive" }), null] }))
    expect(res.status).toBe(500)
    expect(await prisma.auditLog.count({ where: { action: "vex_imported" } })).toBe(1)
  })

  it("matches an OS package whose purl carries a point-release distro qualifier and an encoded version", async () => {
    // Shape of a Trivy-generated VEX/SBOM ref. Alerts store the OSV ecosystem
    // heretix-api matched on ("Rocky Linux:9"), so the qualifier has to be
    // normalized the same way the SBOM importer does or nothing ever matches.
    const { asset, alert } = await createAssetWithAlert({
      packageName: "openssl-libs",
      packageVersion: "1:3.0.7-24.el9+1",
      ecosystem: "Rocky Linux:9",
    })

    const res = await POST(importRequest(asset.id, {
      bomFormat: "CycloneDX",
      vulnerabilities: [{
        id: "CVE-2026-1111",
        affects: [{ ref: "pkg:rpm/rocky/openssl-libs@1:3.0.7-24.el9%2B1?arch=x86_64&distro=rocky-9.3" }],
        analysis: { state: "not_affected", justification: "code_not_reachable" },
      }],
    }))

    expect(await res.json()).toEqual({ applied: 1, skipped: 0, notFound: 0, unsupportedRange: 0 })
    const updated = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(updated.status).toBe("ignored")
  })

  it("skips not_affected without a justification, since that state cannot be represented", async () => {
    const { asset, alert } = await createAssetWithAlert()

    const res = await POST(importRequest(asset.id, {
      bomFormat: "CycloneDX",
      vulnerabilities: [{
        id: "CVE-2026-1111",
        affects: [{ ref: "pkg:npm/lodash@4.17.20" }],
        analysis: { state: "not_affected" },
      }],
    }))

    expect(await res.json()).toEqual({ applied: 0, skipped: 1, notFound: 0, unsupportedRange: 0 })
    const unchanged = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(unchanged.status).toBe("open")
  })

  it("skips not_affected with a justification CycloneDX does not have, and applies the rest", async () => {
    const { asset, alert } = await createAssetWithAlert()
    const other = await prisma.alert.create({ data: { assetId: asset.id, packageName: "lodash", packageVersion: "4.17.20", ecosystem: "npm", externalId: "CVE-2026-2222", sources: ["osv"] } })
    const res = await POST(importRequest(asset.id, { bomFormat: "CycloneDX", vulnerabilities: [
      statement({ state: "not_affected", justification: "because" }),
      statement({ state: "not_affected", justification: "code_not_reachable" }, "CVE-2026-2222"),
    ] }))
    expect(await res.json()).toMatchObject({ applied: 1, skipped: 1 })
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).status).toBe("open")
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: other.id } })).vexJustification).toBe("code_not_reachable")
  })

  it("resolves an alert on a fixed state and sets resolvedAt", async () => {
    const { asset, alert } = await createAssetWithAlert()

    await POST(importRequest(asset.id, {
      bomFormat: "CycloneDX",
      vulnerabilities: [{
        id: "CVE-2026-1111",
        affects: [{ ref: "pkg:npm/lodash@4.17.20" }],
        analysis: { state: "fixed" },
      }],
    }))

    const updated = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(updated.status).toBe("resolved")
    expect(updated.resolvedAt).not.toBeNull()
  })

  it.each([
    ["resolved", "resolved"], ["resolved_with_pedigree", "resolved"], ["fixed", "resolved"],
    ["in_triage", "in_progress"], ["under_investigation", "in_progress"], ["exploitable", "open"],
  ])("maps the state %s to the status %s", async (state, status) => {
    const { asset, alert } = await createAssetWithAlert()
    const res = await POST(importRequest(asset.id, { bomFormat: "CycloneDX", vulnerabilities: [statement({ state })] }))
    expect(await res.json()).toMatchObject(status === "open" ? { applied: 0, skipped: 1 } : { applied: 1, skipped: 0 })
    const updated = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(updated.status).toBe(status)
    expect(updated.resolvedAt !== null).toBe(status === "resolved")
  })

  it("applies a statement that names its component by id, epoch and all", async () => {
    const { asset, alert } = await createAssetWithAlert({ packageName: "openssl-libs", packageVersion: "1:3.0.7-24.el9", ecosystem: "Rocky Linux:9" })
    const res = await POST(importRequest(asset.id, {
      bomFormat: "CycloneDX",
      components: [{ "bom-ref": "2f1c", type: "library", name: "openssl-libs", version: "1:3.0.7-24.el9", purl: "pkg:rpm/rocky/openssl-libs@3.0.7-24.el9?arch=x86_64&distro=rocky-9.3&epoch=1" }],
      vulnerabilities: [{ id: "CVE-2026-1111", affects: [{ ref: "2f1c" }, { ref: "unknown" }], analysis: { state: "false_positive" } }],
    }))
    expect(await res.json()).toEqual({ applied: 1, skipped: 1, notFound: 0, unsupportedRange: 0 })
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).status).toBe("ignored")
  })

  it("adds the epoch its PURL gives to a version listed without it", async () => {
    const { asset } = await createAssetWithAlert({ packageName: "openssl-libs", packageVersion: "1:3.5.9-1.el9_9", ecosystem: "AlmaLinux:9" })
    const purl = "pkg:rpm/alma/openssl-libs@3.5.9-1.el9_9?arch=x86_64&distro=alma-9.9&epoch=1"
    const res = await POST(importRequest(asset.id, {
      bomFormat: "CycloneDX",
      components: [{ "bom-ref": purl, type: "library", name: "openssl-libs", version: "1:3.5.9-1.el9_9", purl }],
      vulnerabilities: [{ id: "CVE-2026-1111", affects: [{ ref: purl, versions: [{ version: "3.5.9-1.el9_9", status: "affected" }] }], analysis: { state: "false_positive" } }],
    }))
    expect(await res.json()).toEqual({ applied: 1, skipped: 0, notFound: 0, unsupportedRange: 0 })
  })

  describe("a pkg:generic statement", () => {
    const fortios = { packageName: "FortiOS", packageVersion: "7.4.3", ecosystem: "advisory" }
    const generic = (ref: string, versions?: object[]) => ({
      bomFormat: "CycloneDX",
      vulnerabilities: [{ id: "CVE-2026-1111", affects: [{ ref, ...(versions ? { versions } : {}) }], analysis: { state: "false_positive" } }],
    })

    it.each([
      ["an appliance", fortios],
      ["a package of no known ecosystem", { packageName: "php", packageVersion: "8.2.1", ecosystem: "" }],
      ["a product with spaces in its name", { packageName: "Windows Server 2022", packageVersion: "10.0.20348.2000", ecosystem: "product" }],
    ])("is read back from our own export for %s", async (_, pkg) => {
      const { asset, alert } = await createAssetWithAlert({ ...pkg, status: "ignored", ignoreReason: "false_positive" })
      const exported = await (await GET(new NextRequest(`http://localhost/api/vex?assetId=${asset.id}`))).json()
      expect(exported.vulnerabilities[0].affects[0].ref).toMatch(/^pkg:generic\//)
      await prisma.alert.update({ where: { id: alert.id }, data: { status: "open", ignoreReason: null } })

      const res = await POST(importRequest(asset.id, exported))
      expect(await res.json()).toEqual({ applied: 1, skipped: 0, notFound: 0, unsupportedRange: 0 })
      expect(await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).toMatchObject({ status: "ignored", ignoreReason: "false_positive" })
    })

    it("matches a version listed beside the ref", async () => {
      const { asset } = await createAssetWithAlert(fortios)
      const res = await POST(importRequest(asset.id, generic("pkg:generic/FortiOS", [{ version: "7.4.3" }])))
      expect(await res.json()).toMatchObject({ applied: 1, notFound: 0 })
    })

    it("applies to every alert the export would write that way, and to no npm or OS package of the same name", async () => {
      const same = { packageName: "openssl", packageVersion: "3.0.7" }
      const { asset, alert } = await createAssetWithAlert({ ...same, ecosystem: "product" })
      for (const ecosystem of ["", "npm", "Alpine:v3.21"]) {
        await prisma.alert.create({ data: { assetId: asset.id, ...same, ecosystem, externalId: "CVE-2026-1111", sources: ["osv"] } })
      }
      const res = await POST(importRequest(asset.id, generic("pkg:generic/openssl@3.0.7")))
      expect(await res.json()).toMatchObject({ applied: 2 })
      const rows = await prisma.alert.findMany({ where: { assetId: alert.assetId }, orderBy: { ecosystem: "asc" } })
      expect(Object.fromEntries(rows.map((r) => [r.ecosystem, r.status]))).toEqual({ "": "ignored", product: "ignored", npm: "open", "Alpine:v3.21": "open" })
    })

    it("leaves another version and another asset alone", async () => {
      const { asset } = await createAssetWithAlert(fortios)
      expect(await (await POST(importRequest(asset.id, generic("pkg:generic/FortiOS@7.4.4")))).json()).toMatchObject({ applied: 0, notFound: 1 })
      const other = await prisma.asset.create({ data: { name: "host-2", hostname: "host-2", osId: "", osVersionId: "", osName: "" } })
      expect(await (await POST(importRequest(other.id, generic("pkg:generic/FortiOS@7.4.3")))).json()).toMatchObject({ applied: 0, notFound: 1 })
      expect(await prisma.alert.count({ where: { status: "open" } })).toBe(1)
    })
  })

  it("reports unsupportedRange for a VERS-range affected version instead of guessing", async () => {
    const { asset } = await createAssetWithAlert()

    const res = await POST(importRequest(asset.id, {
      bomFormat: "CycloneDX",
      vulnerabilities: [{
        id: "CVE-2026-1111",
        affects: [{ ref: "pkg:npm/lodash", versions: [{ range: "vers:npm/<4.17.21" }] }],
        analysis: { state: "not_affected", justification: "code_not_present" },
      }],
    }))

    expect(await res.json()).toEqual({ applied: 0, skipped: 0, notFound: 0, unsupportedRange: 1 })
  })

  it("reports notFound when no alert matches the package/version/CVE", async () => {
    const { asset } = await createAssetWithAlert()

    const res = await POST(importRequest(asset.id, {
      bomFormat: "CycloneDX",
      vulnerabilities: [{
        id: "CVE-2026-9999",
        affects: [{ ref: "pkg:npm/lodash@4.17.20" }],
        analysis: { state: "fixed" },
      }],
    }))

    expect(await res.json()).toEqual({ applied: 0, skipped: 0, notFound: 1, unsupportedRange: 0 })
  })
})

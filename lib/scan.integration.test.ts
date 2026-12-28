import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { batchSearch, getSourceStatus, searchAllByCPE } from "@/lib/heretix-api"
import { WRITE_SLICE } from "@/lib/in-slices"
import { carryForwardAlerts } from "@/lib/alerts"
import { scanAsset } from "@/lib/scan"
import { createLimiter } from "@/lib/scan-queue"
import { notifySlackIfNeeded } from "@/lib/slack"
import { MISSING_GRACE_MS } from "@/lib/scan-resolve"

vi.mock("@/lib/heretix-api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/heretix-api")>("@/lib/heretix-api")
  return {
    ...actual,
    batchSearch: vi.fn().mockResolvedValue([]),
    searchAllByCPE: vi.fn().mockResolvedValue({ results: [], total: 0, truncated: false, complete: true }),
    // A heretix-api that does not say when its sources loaded, unless a test says otherwise.
    getSourceStatus: vi.fn().mockResolvedValue(null),
  }
})

const mockedBatchSearch = batchSearch as unknown as ReturnType<typeof vi.fn>
const mockedSearchByCPE = searchAllByCPE as unknown as ReturnType<typeof vi.fn>
const NO_CPE_RESULTS = { results: [], total: 0, truncated: false, complete: true }
const mockedSourceStatus = getSourceStatus as unknown as ReturnType<typeof vi.fn>

vi.mock("@/lib/slack", () => ({
  notifySlackIfNeeded: vi.fn().mockResolvedValue(undefined),
}))

const mockedSlack = notifySlackIfNeeded as unknown as ReturnType<typeof vi.fn>

async function createAsset() {
  return prisma.asset.create({
    data: { name: "host-1", hostname: "host-1", osId: "debian", osVersionId: "13", osName: "Debian 13" },
  })
}

describe("scanAsset — changes made while it runs", () => {
  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset().mockResolvedValue([])
    mockedSearchByCPE.mockReset().mockResolvedValue(NO_CPE_RESULTS)
    mockedSlack.mockClear()
  })

  type Sent = { package: string; version: string; ecosystem?: string }
  const answer = (...ids: string[]) => async (sent: Sent[]) => sent.map((p) => ({
    ...p,
    vulnerabilities: ids.map((id) => ({ id, externalId: id, source: "osv", sources: ["osv"], severity: "HIGH", cvssScore: 7.5, aliases: [] })),
    total: ids.length,
    truncated: false,
  }))
  /** heretix-api's answer, with something happening in the console before it arrives. */
  const during = (change: () => Promise<unknown>, reply: ReturnType<typeof answer>) => async (sent: Sent[]) => {
    await change()
    return reply(sent)
  }
  const addPackage = (assetId: string, name: string, version = "1.0") =>
    prisma.package.create({ data: { assetId, name, version, rawVersion: version, ecosystem: "npm", source: "sbom", deps: [] } })

  it.each(["ignored", "in_progress"])("keeps an alert someone set to %s instead of resolving it", async (status) => {
    const asset = await createAsset()
    await addPackage(asset.id, "app")
    const dev = await addPackage(asset.id, "dev-tool")
    mockedBatchSearch.mockImplementation(answer("CVE-2026-1"))
    await scanAsset(asset.id)
    const alert = await prisma.alert.findFirstOrThrow({ where: { packageName: "dev-tool" } })

    await prisma.package.update({ where: { id: dev.id }, data: { scope: "excluded" } })
    mockedBatchSearch.mockImplementation(during(
      () => prisma.alert.update({ where: { id: alert.id }, data: { status, ignoreReason: status === "ignored" ? "accepted_risk" : null } }),
      answer("CVE-2026-1"),
    ))
    expect(await scanAsset(asset.id)).toMatchObject({ resolvedAlerts: 0 })
    expect(await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).toMatchObject({ status, resolveReason: null })
    expect(await prisma.alertEvent.count({ where: { alertId: alert.id, type: "status_changed" } })).toBe(0)
  })

  it("does not reopen an auto-resolved alert someone ignored meanwhile, nor announce it", async () => {
    const asset = await createAsset()
    await addPackage(asset.id, "app")
    mockedBatchSearch.mockImplementation(answer("CVE-2026-1"))
    await scanAsset(asset.id)
    const alert = await prisma.alert.findFirstOrThrow()
    await prisma.alert.update({ where: { id: alert.id }, data: { status: "resolved", resolvedAt: new Date(), resolveReason: "Auto-resolved: test" } })
    mockedSlack.mockClear()

    mockedBatchSearch.mockImplementation(during(
      () => prisma.alert.update({ where: { id: alert.id }, data: { status: "ignored", ignoreReason: "accepted_risk" } }),
      answer("CVE-2026-1"),
    ))
    await scanAsset(asset.id)
    expect(await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).toMatchObject({ status: "ignored", ignoreReason: "accepted_risk" })
    expect(mockedSlack).not.toHaveBeenCalled()
  })

  it("raises nothing for a version an import replaced, and finds the new one next time", async () => {
    const asset = await createAsset()
    const pkg = await addPackage(asset.id, "app")
    await addPackage(asset.id, "other")
    mockedBatchSearch.mockImplementation(during(
      () => prisma.package.update({ where: { id: pkg.id }, data: { version: "1.1", rawVersion: "1.1" } }),
      answer("CVE-2026-1"),
    ))
    expect(await scanAsset(asset.id)).toMatchObject({ newAlerts: 1 })
    expect((await prisma.alert.findMany()).map((a) => a.packageName)).toEqual(["other"])
    expect(mockedSlack.mock.calls[0][0].alerts).toHaveLength(1)

    mockedBatchSearch.mockImplementation(answer("CVE-2026-1"))
    await scanAsset(asset.id)
    expect(await prisma.alert.findFirstOrThrow({ where: { packageName: "app" } })).toMatchObject({ packageVersion: "1.1", status: "open" })
  })

  it("does not judge an alert that moved to the version an import brought", async () => {
    const asset = await createAsset()
    const pkg = await addPackage(asset.id, "app")
    mockedBatchSearch.mockImplementation(answer("CVE-2026-1"))
    await scanAsset(asset.id)

    const from = { assetId: asset.id, name: "app", version: "1.0", ecosystem: "npm" }
    mockedBatchSearch.mockImplementation(during(async () => {
      await prisma.package.update({ where: { id: pkg.id }, data: { version: "1.1", rawVersion: "1.1" } })
      await carryForwardAlerts(from, { ...from, version: "1.1" })
    }, answer()))
    expect(await scanAsset(asset.id)).toMatchObject({ resolvedAlerts: 0 })
    expect(await prisma.alert.findFirstOrThrow()).toMatchObject({ packageVersion: "1.1", status: "open", missingSince: null })
  })

  it("scans one asset once at a time, even when several scans may run at once", async () => {
    const queueKey = Symbol.for("heretix.scanQueue")
    const g = globalThis as unknown as Record<symbol, unknown>
    const before = g[queueKey]
    g[queueKey] = createLimiter(2)
    try {
      const asset = await createAsset()
      await addPackage(asset.id, "app")
      mockedBatchSearch.mockImplementation(during(() => new Promise((r) => setTimeout(r, 50)), answer("CVE-2026-1")))
      const results = await Promise.all([scanAsset(asset.id), scanAsset(asset.id)])
      expect(results.map((r) => r.newAlerts)).toEqual([1, 0])
    } finally {
      g[queueKey] = before
    }
  })
})

describe("scanAsset — packages searched by CPE", () => {
  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset().mockResolvedValue([])
    mockedSearchByCPE.mockReset().mockResolvedValue(NO_CPE_RESULTS)
  })

  const finding = (n: number) => ({ id: `v${n}`, externalId: `CVE-2026-${n}`, source: "nvd", sources: ["nvd"], severity: "HIGH", cvssScore: 7.5, aliases: [] })
  const findings = (count: number) => Array.from({ length: count }, (_, i) => finding(1000 + i))

  async function createAppliance() {
    const asset = await createAsset()
    const pkg = await prisma.package.create({
      data: { assetId: asset.id, name: "FortiOS", version: "7.4.3", rawVersion: "7.4.3", ecosystem: "", source: "manual", cpe: "cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*", deps: [] },
    })
    return { asset, pkg }
  }

  it("raises an alert for every finding, past the first 50, and notices one that is gone", async () => {
    const { asset, pkg } = await createAppliance()
    mockedSearchByCPE.mockResolvedValue({ results: findings(71), total: 71, truncated: false, complete: true })
    await scanAsset(asset.id)
    expect(await prisma.alert.count({ where: { assetId: asset.id, status: "open" } })).toBe(71)
    expect(await prisma.package.findUniqueOrThrow({ where: { id: pkg.id } })).toMatchObject({ findingsCut: false })

    mockedSearchByCPE.mockResolvedValue({ results: findings(70), total: 70, truncated: false, complete: true })
    await scanAsset(asset.id)
    const missing = await prisma.alert.findMany({ where: { assetId: asset.id, missingSince: { not: null } } })
    expect(missing.map((a) => a.externalId)).toEqual(["CVE-2026-1070"])
  })

  it("records a cut package and leaves its missing alerts alone", async () => {
    const { asset, pkg } = await createAppliance()
    mockedSearchByCPE.mockResolvedValue({ results: findings(3), total: 3, truncated: false, complete: true })
    await scanAsset(asset.id)

    mockedSearchByCPE.mockResolvedValue({ results: findings(2), total: 25_000, truncated: true, complete: false })
    await scanAsset(asset.id)
    expect(await prisma.package.findUniqueOrThrow({ where: { id: pkg.id } })).toMatchObject({ findingsCut: true, findingsMatched: 25_000, findingsReturned: 2 })
    expect(await prisma.alert.count({ where: { assetId: asset.id, missingSince: { not: null } } })).toBe(0)
  })

  it("resolves nothing on the pages of an older heretix-api, which may miss one, and does not call them cut", async () => {
    const { asset, pkg } = await createAppliance()
    mockedSearchByCPE.mockResolvedValue({ results: findings(3), total: null, truncated: false, complete: true })
    await scanAsset(asset.id)

    mockedSearchByCPE.mockResolvedValue({ results: findings(2), total: null, truncated: false, complete: false })
    await scanAsset(asset.id)
    expect(await prisma.alert.count({ where: { assetId: asset.id, missingSince: { not: null } } })).toBe(0)
    expect(await prisma.package.findUniqueOrThrow({ where: { id: pkg.id } })).toMatchObject({ findingsCut: false })
  })
})

describe("scanAsset — scope=excluded packages", () => {
  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset().mockResolvedValue([])
    mockedSearchByCPE.mockReset().mockResolvedValue(NO_CPE_RESULTS)
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("never sends a scope=excluded package to heretix-api", async () => {
    const asset = await createAsset()
    await prisma.package.create({
      data: { assetId: asset.id, name: "lodash", version: "4.17.20", rawVersion: "4.17.20", ecosystem: "npm", source: "sbom", deps: [] },
    })
    await prisma.package.create({
      data: { assetId: asset.id, name: "linux-libc-dev", version: "6.12.107-1", rawVersion: "6.12.107-1", ecosystem: "Debian:13", source: "sbom", scope: "excluded", deps: [] },
    })

    await scanAsset(asset.id)

    expect(mockedBatchSearch).toHaveBeenCalledTimes(1)
    const queriedNames = mockedBatchSearch.mock.calls[0][0].map((p: { package: string }) => p.package)
    expect(queriedNames).toEqual(["lodash"])
  })

  it("sends the source package and its version with an OS package, and nothing extra with others", async () => {
    const asset = await createAsset()
    await prisma.package.create({
      data: { assetId: asset.id, name: "dmsetup", version: "2:1.02.205-2", rawVersion: "2:1.02.205-2", ecosystem: "Debian:13", source: "sbom", deps: [], sourcePackage: "lvm2", sourceVersion: "2.03.31-2" },
    })
    await prisma.package.create({
      data: { assetId: asset.id, name: "mount", version: "2.41-5", rawVersion: "2.41-5", ecosystem: "Debian:13", source: "sbom", deps: [], sourcePackage: "util-linux" },
    })
    await prisma.package.create({
      data: { assetId: asset.id, name: "lodash", version: "4.17.20", rawVersion: "4.17.20", ecosystem: "npm", source: "sbom", deps: [] },
    })

    await scanAsset(asset.id)

    const sent = Object.fromEntries(mockedBatchSearch.mock.calls[0][0].map((p: { package: string }) => [p.package, p]))
    expect(sent.dmsetup).toEqual({ package: "dmsetup", version: "2:1.02.205-2", ecosystem: "Debian:13", sourcePackage: "lvm2", sourceVersion: "2.03.31-2" })
    expect(sent.mount).toEqual({ package: "mount", version: "2.41-5", ecosystem: "Debian:13", sourcePackage: "util-linux" })
    expect(sent.lodash).toEqual({ package: "lodash", version: "4.17.20", ecosystem: "npm" })
  })

  it("never sends a scope=excluded CPE-matched package to heretix-api", async () => {
    const asset = await createAsset()
    await prisma.package.create({
      data: {
        assetId: asset.id, name: "binutils", version: "2.44-3", rawVersion: "2.44-3", ecosystem: "Debian:13",
        source: "sbom", scope: "excluded", cpe: "cpe:2.3:a:gnu:binutils:2.44:*:*:*:*:*:*:*", deps: [],
      },
    })

    await scanAsset(asset.id)

    expect(mockedSearchByCPE).not.toHaveBeenCalled()
  })

  it("auto-resolves a pre-existing alert on a package that is now classified excluded, without querying heretix-api for it", async () => {
    const asset = await createAsset()
    await prisma.package.create({
      data: { assetId: asset.id, name: "linux-libc-dev", version: "6.12.107-1", rawVersion: "6.12.107-1", ecosystem: "Debian:13", source: "sbom", scope: "excluded", deps: [] },
    })
    const alert = await prisma.alert.create({
      data: {
        assetId: asset.id, packageName: "linux-libc-dev", packageVersion: "6.12.107-1", ecosystem: "Debian:13",
        externalId: "CVE-2026-0001", sources: ["osv"], status: "open",
      },
    })

    const result = await scanAsset(asset.id)

    expect(result.resolvedAlerts).toBe(1)
    expect(mockedBatchSearch).not.toHaveBeenCalled()
    const updated = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(updated.status).toBe("resolved")
    expect(updated.resolveReason).toBe("Auto-resolved: package is excluded from scanning")
  })
})

describe("scanAsset — inactive kernels", () => {
  const RUNNING = "4.18.0-553.190.1.el8_10"
  const OLD = "4.18.0-553.el8_10"

  async function createAlmaAsset() {
    return prisma.asset.create({
      data: { name: "alma", hostname: "alma", osId: "almalinux", osVersionId: "8.10", osName: "AlmaLinux 8.10" },
    })
  }
  async function addKernel(assetId: string, name: string, version: string, inUse: boolean | null) {
    return prisma.package.create({
      data: { assetId, name, version, rawVersion: version, ecosystem: "AlmaLinux:8", source: "sbom", inUse, deps: [] },
    })
  }
  const queried = () => mockedBatchSearch.mock.calls.flatMap((c) => c[0].map((p: { package: string; version: string }) => `${p.package} ${p.version}`))

  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset().mockResolvedValue([])
    mockedSearchByCPE.mockReset().mockResolvedValue(NO_CPE_RESULTS)
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("does not send a kernel the host did not boot, marks it, and closes its alerts with a reason of their own", async () => {
    const asset = await createAlmaAsset()
    await addKernel(asset.id, "kernel-core", RUNNING, true)
    const old = await addKernel(asset.id, "kernel-core", OLD, false)
    const alert = await prisma.alert.create({
      data: { assetId: asset.id, packageName: "kernel-core", packageVersion: OLD, ecosystem: "AlmaLinux:8", externalId: "CVE-2026-0001", sources: ["red-hat-vex"], status: "open" },
    })

    const result = await scanAsset(asset.id)

    expect(queried()).toEqual([`kernel-core ${RUNNING}`])
    expect(result.resolvedAlerts).toBe(1)
    const closed = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(closed.status).toBe("resolved")
    expect(closed.resolveReason).toBe("Auto-resolved: installed kernel that is not the running one")
    const marked = await prisma.package.findUniqueOrThrow({ where: { id: old.id } })
    expect(marked.scope).toBe("excluded")
    expect(marked.category).toBe("kernel-inactive")
  })

  it("scans every kernel when no running one is known", async () => {
    const asset = await createAlmaAsset()
    await addKernel(asset.id, "kernel-core", RUNNING, null)
    await addKernel(asset.id, "kernel-core", OLD, null)

    await scanAsset(asset.id)

    expect(queried().sort()).toEqual([`kernel-core ${OLD}`, `kernel-core ${RUNNING}`].sort())
  })

  it("scans the old kernel again, and reopens its alerts, once the setting is switched off", async () => {
    const asset = await createAlmaAsset()
    await addKernel(asset.id, "kernel-core", RUNNING, true)
    const old = await addKernel(asset.id, "kernel-core", OLD, false)
    const alert = await prisma.alert.create({
      data: { assetId: asset.id, packageName: "kernel-core", packageVersion: OLD, ecosystem: "AlmaLinux:8", externalId: "CVE-2026-0001", sources: ["red-hat-vex"], status: "open" },
    })
    await scanAsset(asset.id)
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).status).toBe("resolved")

    await prisma.setting.create({ data: { key: "EXCLUDE_INACTIVE_KERNELS", value: "false" } })
    mockedBatchSearch.mockReset().mockImplementation(async (pkgs: { package: string; version: string; ecosystem: string }[]) =>
      pkgs.map((p) => ({
        package: p.package, version: p.version, ecosystem: p.ecosystem, vulnerabilities: p.version === OLD
          ? [{
            id: "CVE-2026-0001", externalId: "CVE-2026-0001", source: "red-hat-vex", sources: ["red-hat-vex"],
            severity: "HIGH", cvssScore: 7.5, cvssVector: null, summary: null, publishedAt: null,
            approximateMatch: false, isKev: false, epssScore: null, epssPercentile: null, fixedVersion: null,
          }] : [],
      })))
    await scanAsset(asset.id)

    expect(queried().sort()).toEqual([`kernel-core ${OLD}`, `kernel-core ${RUNNING}`].sort())
    const marked = await prisma.package.findUniqueOrThrow({ where: { id: old.id } })
    expect(marked.scope).toBeNull()
    expect(marked.category).toBeNull()
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).status).toBe("open")
  })

  it("leaves a kernel header that heretix-cli already marked excluded as it was", async () => {
    const asset = await createAlmaAsset()
    await addKernel(asset.id, "kernel-core", RUNNING, true)
    await prisma.package.create({
      data: { assetId: asset.id, name: "kernel-headers", version: RUNNING, rawVersion: RUNNING, ecosystem: "AlmaLinux:8", source: "sbom", scope: "excluded", category: "kernel", deps: [] },
    })

    await scanAsset(asset.id)

    expect(queried()).toEqual([`kernel-core ${RUNNING}`])
    const header = await prisma.package.findFirstOrThrow({ where: { assetId: asset.id, name: "kernel-headers" } })
    expect(header.category).toBe("kernel")
  })
})

describe("scanAsset — Alert.sourcePackage (display-only grouping label)", () => {
  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset().mockResolvedValue([])
    mockedSearchByCPE.mockReset().mockResolvedValue(NO_CPE_RESULTS)
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("copies the matched package's sourcePackage onto a newly created alert", async () => {
    const asset = await createAsset()
    await prisma.package.create({
      data: {
        assetId: asset.id, name: "libbinutils", version: "2.44-3", rawVersion: "2.44-3", ecosystem: "Debian:13",
        source: "sbom", sourcePackage: "binutils", deps: [],
      },
    })
    mockedBatchSearch.mockResolvedValue([{
      package: "libbinutils", version: "2.44-3", ecosystem: "Debian:13",
      vulnerabilities: [{
        id: "CVE-2026-0002", externalId: "CVE-2026-0002", source: "osv", sources: ["osv"],
        severity: "HIGH", cvssScore: 7.5, cvssVector: null, summary: null, publishedAt: null,
        approximateMatch: false, isKev: false, epssScore: null, epssPercentile: null, fixedVersion: null,
      }],
    }])

    await scanAsset(asset.id)

    const alert = await prisma.alert.findFirstOrThrow({ where: { assetId: asset.id, packageName: "libbinutils" } })
    expect(alert.sourcePackage).toBe("binutils")
  })

  it("copies the component heretix-api reports onto the alert, and keeps an existing alert's current", async () => {
    // Microsoft's tag for the part of Windows Server a CVE is in.
    const asset = await createAsset()
    await prisma.package.create({
      data: {
        assetId: asset.id, name: "Windows Server 2022", version: "10.0.20348.5622", rawVersion: "10.0.20348.5622",
        ecosystem: "advisory", source: "sbom", deps: [],
      },
    })
    const finding = (id: string, component?: string) => ({
      id, externalId: id, source: "advisory-microsoft", sources: ["advisory-microsoft"],
      severity: "HIGH", cvssScore: 7.5, cvssVector: null, summary: null, publishedAt: null,
      approximateMatch: false, isKev: false, epssScore: null, epssPercentile: null, fixedVersion: "10.0.20348.5761",
      ...(component && { component }),
    })
    const answer = (components: [string?, string?]) => [{
      package: "Windows Server 2022", version: "10.0.20348.5622", ecosystem: "advisory", total: 2, truncated: false,
      vulnerabilities: [finding("CVE-2026-9101", components[0]), finding("CVE-2026-9102", components[1])],
    }]

    mockedBatchSearch.mockResolvedValue(answer(["Windows Kernel", undefined]))
    await scanAsset(asset.id)
    const component = async (externalId: string) => (await prisma.alert.findFirstOrThrow({ where: { externalId } })).component
    expect(await component("CVE-2026-9101")).toBe("Windows Kernel")
    expect(await component("CVE-2026-9102")).toBeNull()

    // A later scan fills in what an earlier one (or an older heretix-api) did not have.
    mockedBatchSearch.mockResolvedValue(answer(["Windows Kernel", "Windows NTFS"]))
    await scanAsset(asset.id)
    expect(await component("CVE-2026-9102")).toBe("Windows NTFS")
  })

  it("keeps an alert's sources and AlmaLinux advisory current, as an advisory imported later joins them", async () => {
    const asset = await createAsset()
    await prisma.package.create({
      data: {
        assetId: asset.id, name: "rsyslog", version: "8.2102.0-15.el8_10.4", rawVersion: "8.2102.0-15.el8_10.4",
        ecosystem: "AlmaLinux:8", source: "sbom", deps: [],
      },
    })
    const answer = (sources: string[], aliases: string[]) => [{
      package: "rsyslog", version: "8.2102.0-15.el8_10.4", ecosystem: "AlmaLinux:8", total: 1, truncated: false,
      vulnerabilities: [{
        id: "m1", externalId: "CVE-2026-92709", source: "nvd", sources, aliases,
        severity: "HIGH", cvssScore: 7.5, cvssVector: null, summary: null, publishedAt: null,
        approximateMatch: false, isKev: false, epssScore: null, epssPercentile: null, fixedVersion: "0:8.2102.0-15.el8_10.5",
      }],
    }]
    const alert = () => prisma.alert.findFirstOrThrow({ where: { assetId: asset.id, externalId: "CVE-2026-92709" } })

    // Red Hat's data only, before AlmaLinux's advisory is imported.
    mockedBatchSearch.mockResolvedValue(answer(["red-hat-vex"], ["CVE-2026-92709"]))
    await scanAsset(asset.id)
    expect(await alert()).toMatchObject({ sources: ["red-hat-vex"], distroAdvisory: null })

    mockedBatchSearch.mockResolvedValue(answer(["red-hat-vex", "osv"], ["CVE-2026-92709", "ALSA-2026:106287"]))
    await scanAsset(asset.id)
    expect(await alert()).toMatchObject({ sources: ["red-hat-vex", "osv"], distroAdvisory: "ALSA-2026:106287" })
    // Not a change to the finding: no timeline event beyond the detection.
    expect(await prisma.alertEvent.count({ where: { alertId: (await alert()).id } })).toBe(1)
  })

  it("leaves sourcePackage null when the package has no source-package split", async () => {
    const asset = await createAsset()
    await prisma.package.create({
      data: { assetId: asset.id, name: "lodash", version: "4.17.20", rawVersion: "4.17.20", ecosystem: "npm", source: "sbom", deps: [] },
    })
    mockedBatchSearch.mockResolvedValue([{
      package: "lodash", version: "4.17.20", ecosystem: "npm",
      vulnerabilities: [{
        id: "CVE-2026-0003", externalId: "CVE-2026-0003", source: "osv", sources: ["osv"],
        severity: "MEDIUM", cvssScore: 5.0, cvssVector: null, summary: null, publishedAt: null,
        approximateMatch: false, isKev: false, epssScore: null, epssPercentile: null, fixedVersion: null,
      }],
    }])

    await scanAsset(asset.id)

    const alert = await prisma.alert.findFirstOrThrow({ where: { assetId: asset.id, packageName: "lodash" } })
    expect(alert.sourcePackage).toBeNull()
  })
})

describe("scanAsset — reopening a no-fix acceptance once a fix exists", () => {
  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset().mockResolvedValue([])
    mockedSearchByCPE.mockReset().mockResolvedValue(NO_CPE_RESULTS)
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  const finding = (fixedVersion: string | null) => [{
    package: "libxml2", version: "2.9.13-1", ecosystem: "Red Hat:9",
    vulnerabilities: [{
      id: "CVE-2026-0004", externalId: "CVE-2026-0004", source: "osv", sources: ["osv"],
      severity: "MEDIUM", cvssScore: 5.0, cvssVector: null, summary: null, publishedAt: null,
      approximateMatch: false, isKev: false, epssScore: null, epssPercentile: null, fixedVersion,
    }],
  }]

  async function acceptedAlert(reopenOnFix: boolean) {
    const asset = await createAsset()
    await prisma.package.create({
      data: { assetId: asset.id, name: "libxml2", version: "2.9.13-1", rawVersion: "2.9.13-1", ecosystem: "Red Hat:9", source: "sbom", deps: [] },
    })
    const alert = await prisma.alert.create({
      data: {
        assetId: asset.id, packageName: "libxml2", packageVersion: "2.9.13-1", ecosystem: "Red Hat:9",
        externalId: "CVE-2026-0004", sources: ["osv"], severity: "MEDIUM", cvssScore: 5.0,
        status: "ignored", ignoreReason: "accepted_risk", reopenOnFix,
      },
    })
    return { asset, alert }
  }

  it("keeps it ignored while there is still no fix, and reopens it when a scan reports a fixed version", async () => {
    const { asset, alert } = await acceptedAlert(true)

    mockedSlack.mockClear()
    mockedBatchSearch.mockResolvedValue(finding(null))
    await scanAsset(asset.id)
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).status).toBe("ignored")
    expect(mockedSlack).not.toHaveBeenCalled()

    mockedBatchSearch.mockResolvedValue(finding("2.9.13-6.el9"))
    await scanAsset(asset.id)
    expect(mockedSlack).toHaveBeenCalledWith(expect.objectContaining({
      triggerType: "reopened",
      alerts: [expect.objectContaining({ externalId: "CVE-2026-0004", note: "fix now available: 2.9.13-6.el9" })],
    }))
    const reopened = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(reopened).toMatchObject({ status: "open", ignoreReason: null, reopenOnFix: false, fixedVersion: "2.9.13-6.el9" })
    const events = await prisma.alertEvent.findMany({ where: { alertId: alert.id, type: "status_changed" } })
    expect(events.map((e) => e.data)).toContainEqual(expect.objectContaining({ from: "ignored", to: "open" }))
  })

  it("leaves an accepted risk decided some other way ignored when a fix appears", async () => {
    const { asset, alert } = await acceptedAlert(false)
    mockedBatchSearch.mockResolvedValue(finding("2.9.13-6.el9"))
    await scanAsset(asset.id)
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).status).toBe("ignored")
  })

  describe("a fix appears for an open or in-progress alert", () => {
    const fixNotices = () => mockedSlack.mock.calls.filter(([arg]) => arg.triggerType === "fix_available")

    async function openAlertWithoutFix(status = "open") {
      const { asset, alert } = await acceptedAlert(false)
      await prisma.alert.update({ where: { id: alert.id }, data: { status, ignoreReason: null } })
      return { asset, alert }
    }

    it("records it on the timeline and says so in Slack once, when the fixed version first arrives", async () => {
      const { asset, alert } = await openAlertWithoutFix()

      mockedSlack.mockClear()
      mockedBatchSearch.mockResolvedValue(finding(null))
      await scanAsset(asset.id)
      expect(fixNotices()).toHaveLength(0)

      mockedBatchSearch.mockResolvedValue(finding("2.9.13-6.el9"))
      await scanAsset(asset.id)
      expect(fixNotices()).toHaveLength(1)
      expect(fixNotices()[0][0]).toMatchObject({
        alerts: [expect.objectContaining({ externalId: "CVE-2026-0004", note: "fixed in 2.9.13-6.el9" })],
      })
      expect(await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).toMatchObject({ status: "open", fixedVersion: "2.9.13-6.el9" })
      const events = await prisma.alertEvent.findMany({ where: { alertId: alert.id, type: "fix_available" } })
      expect(events.map((e) => e.data)).toEqual([{ fixedVersion: "2.9.13-6.el9" }])

      // The same answer again, and then a newer fix, are not news.
      await scanAsset(asset.id)
      mockedBatchSearch.mockResolvedValue(finding("2.9.13-7.el9"))
      await scanAsset(asset.id)
      expect(fixNotices()).toHaveLength(1)
      expect(await prisma.alertEvent.count({ where: { alertId: alert.id, type: "fix_available" } })).toBe(1)
    })

    it("announces it for an alert somebody is working on too", async () => {
      const { asset, alert } = await openAlertWithoutFix("in_progress")
      mockedSlack.mockClear()
      mockedBatchSearch.mockResolvedValue(finding("2.9.13-6.el9"))
      await scanAsset(asset.id)
      expect(fixNotices()).toHaveLength(1)
      expect(await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).toMatchObject({ status: "in_progress", fixedVersion: "2.9.13-6.el9" })
      expect(await prisma.alertEvent.count({ where: { alertId: alert.id, type: "fix_available" } })).toBe(1)
    })

    it("says nothing for an alert that was set aside", async () => {
      const { asset, alert } = await openAlertWithoutFix("ignored")
      mockedSlack.mockClear()
      mockedBatchSearch.mockResolvedValue(finding("2.9.13-6.el9"))
      await scanAsset(asset.id)
      expect(fixNotices()).toHaveLength(0)
      expect(await prisma.alertEvent.count({ where: { alertId: alert.id, type: "fix_available" } })).toBe(0)
    })
  })

  async function resolvedAlert(resolveReason: string) {
    const { asset, alert } = await acceptedAlert(false)
    await prisma.alert.update({
      where: { id: alert.id },
      data: { status: "resolved", ignoreReason: null, resolvedAt: new Date(), resolveReason },
    })
    return { asset, alert }
  }

  it("says in Slack that an alert the scan had auto-resolved is back", async () => {
    const { asset, alert } = await resolvedAlert("Auto-resolved: no longer reported by heretix-api")
    mockedSlack.mockClear()
    mockedBatchSearch.mockResolvedValue(finding(null))
    await scanAsset(asset.id)

    expect((await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).status).toBe("open")
    expect(mockedSlack).toHaveBeenCalledWith(expect.objectContaining({
      triggerType: "reopened",
      alerts: [expect.objectContaining({ externalId: "CVE-2026-0004", note: "detected again after an auto-resolve" })],
    }))
  })

  it("does not reopen, or announce, an alert a person resolved", async () => {
    const { asset, alert } = await resolvedAlert("Patched by hand")
    mockedSlack.mockClear()
    mockedBatchSearch.mockResolvedValue(finding(null))
    await scanAsset(asset.id)

    expect((await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })).status).toBe("resolved")
    expect(mockedSlack).not.toHaveBeenCalledWith(expect.objectContaining({ triggerType: "reopened" }))
  })
})

describe("scanAsset — alerts heretix-api stops reporting", () => {
  const DAY = 24 * 60 * 60 * 1000

  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset().mockResolvedValue([])
    mockedSearchByCPE.mockReset().mockResolvedValue(NO_CPE_RESULTS)
    mockedSlack.mockClear()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  // A complete, empty answer for a package: what makes its absences meaningful.
  const noFindings = (name: string, version: string) => [{ package: name, version, ecosystem: "npm", vulnerabilities: [] }]

  async function setup(ids: string[], alertData: Record<string, unknown> = {}) {
    const asset = await createAsset()
    await prisma.package.create({
      data: { assetId: asset.id, name: "lodash", version: "4.17.20", rawVersion: "4.17.20", ecosystem: "npm", source: "sbom", deps: [] },
    })
    const alerts = []
    for (const externalId of ids) {
      alerts.push(await prisma.alert.create({
        data: { assetId: asset.id, packageName: "lodash", packageVersion: "4.17.20", ecosystem: "npm", externalId, sources: ["osv"], status: "open", ...alertData },
      }))
    }
    mockedBatchSearch.mockResolvedValue(noFindings("lodash", "4.17.20"))
    return { asset, alerts }
  }

  it("starts a grace period at the first miss, and resolves only once it has run out", async () => {
    const { asset, alerts } = await setup(["CVE-2026-3001"])
    const [alert] = alerts

    const first = await scanAsset(asset.id)
    expect(first).toMatchObject({ resolvedAlerts: 0, heldAlerts: 0 })
    const waiting = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(waiting.status).toBe("open")
    expect(waiting.missingSince).not.toBeNull()

    // Still inside the grace period on a second scan straight away.
    expect((await scanAsset(asset.id)).resolvedAlerts).toBe(0)

    await prisma.alert.update({ where: { id: alert.id }, data: { missingSince: new Date(Date.now() - MISSING_GRACE_MS - 60_000) } })
    expect((await scanAsset(asset.id)).resolvedAlerts).toBe(1)
    const resolved = await prisma.alert.findUniqueOrThrow({ where: { id: alert.id } })
    expect(resolved).toMatchObject({ status: "resolved", resolveReason: "Auto-resolved: no longer reported by heretix-api", missingSince: null })
  })

  it("past the grace period, waits until the finding's sources have loaded again since it went missing", async () => {
    const missingSince = new Date(Date.now() - MISSING_GRACE_MS - DAY)
    const { asset, alerts } = await setup(["CVE-2026-3011"], { missingSince })
    const status = (osvNpm: Date | null) => [
      { source: "osv-npm", label: "OSV npm", state: "ok", lastSuccessAt: osvNpm?.toISOString() ?? null, lastRunAt: null, consecutiveFailures: 0, error: null, fetchFailed: null },
      // Not related to an npm finding: never loaded, and it holds nothing up.
      { source: "advisory-sophos", label: "Sophos", state: "failed", lastSuccessAt: null, lastRunAt: null, consecutiveFailures: 3, error: "503", fetchFailed: null },
    ]

    // The npm load last completed before the alert went missing (a host asleep for days): it waits.
    mockedSourceStatus.mockResolvedValue(status(new Date(missingSince.getTime() - DAY)))
    expect(await scanAsset(asset.id)).toMatchObject({ resolvedAlerts: 0, heldAlerts: 0 })
    expect(await prisma.alert.findUniqueOrThrow({ where: { id: alerts[0].id } })).toMatchObject({ status: "open", missingSince })

    // Loaded again since, and still not reported: resolved.
    mockedSourceStatus.mockResolvedValue(status(new Date()))
    expect((await scanAsset(asset.id)).resolvedAlerts).toBe(1)
    expect(await prisma.alert.findUniqueOrThrow({ where: { id: alerts[0].id } }))
      .toMatchObject({ status: "resolved", resolveReason: "Auto-resolved: no longer reported by heretix-api" })
    mockedSourceStatus.mockReset().mockResolvedValue(null)
  })

  it("uses the last source check when heretix-api cannot be asked", async () => {
    const missingSince = new Date(Date.now() - MISSING_GRACE_MS - DAY)
    const { asset, alerts } = await setup(["CVE-2026-3012"], { missingSince })
    const stale = new Date(missingSince.getTime() - DAY).toISOString()
    await prisma.setting.create({
      data: {
        key: "HERETIX_API_SOURCE_STATUS",
        value: JSON.stringify({
          checkedAt: new Date().toISOString(),
          sources: [{ source: "osv-npm", label: "OSV npm", state: "stale", lastSuccessAt: stale, lastRunAt: stale, consecutiveFailures: 0, error: null, fetchFailed: null }],
          notified: [],
        }),
      },
    })
    mockedSourceStatus.mockRejectedValue(new Error("connect ECONNREFUSED"))
    expect((await scanAsset(asset.id)).resolvedAlerts).toBe(0)
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: alerts[0].id } })).status).toBe("open")
    mockedSourceStatus.mockReset().mockResolvedValue(null)
  })

  it("clears the grace period when heretix-api reports the finding again", async () => {
    const { asset, alerts } = await setup(["CVE-2026-3002"], { missingSince: new Date(Date.now() - MISSING_GRACE_MS - DAY) })
    mockedBatchSearch.mockResolvedValue([{
      package: "lodash", version: "4.17.20", ecosystem: "npm",
      vulnerabilities: [{
        id: "CVE-2026-3002", externalId: "CVE-2026-3002", source: "osv", sources: ["osv"],
        severity: "MEDIUM", cvssScore: 5.0, cvssVector: null, summary: null, publishedAt: null,
        approximateMatch: false, isKev: false, epssScore: null, epssPercentile: null, fixedVersion: null,
      }],
    }])

    expect((await scanAsset(asset.id)).resolvedAlerts).toBe(0)
    expect(await prisma.alert.findUniqueOrThrow({ where: { id: alerts[0].id } })).toMatchObject({ status: "open", missingSince: null })
  })

  it("leaves alone the alerts of a package heretix-api cut short, but reconciles a long complete answer", async () => {
    // heretix-api returned only the most severe of more findings than it sends,
    // so an alert missing from the answer may still apply.
    const { asset, alerts } = await setup(["CVE-2026-3005"])
    mockedBatchSearch.mockResolvedValue([{ package: "lodash", version: "4.17.20", ecosystem: "npm", vulnerabilities: [], total: 5128, truncated: true }])
    await scanAsset(asset.id)
    expect(await prisma.alert.findUniqueOrThrow({ where: { id: alerts[0].id } })).toMatchObject({ status: "open", missingSince: null })

    // Marked complete, it is reconciled: the absence starts the grace period.
    mockedBatchSearch.mockResolvedValue([{ package: "lodash", version: "4.17.20", ecosystem: "npm", vulnerabilities: [], total: 0, truncated: false }])
    await scanAsset(asset.id)
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: alerts[0].id } })).missingSince).not.toBeNull()
  })

  it("resolves at once an alert whose package was updated since the last scan", async () => {
    const { asset, alerts } = await setup(["CVE-2026-3003"])
    await prisma.alertEvent.create({
      data: { alertId: alerts[0].id, type: "package_changed", data: { from: "lodash@4.17.19", to: "lodash@4.17.20" } },
    })

    expect((await scanAsset(asset.id)).resolvedAlerts).toBe(1)
    expect(await prisma.alert.findUniqueOrThrow({ where: { id: alerts[0].id } })).toMatchObject({
      status: "resolved", resolveReason: "Auto-resolved: no longer detected after the package was updated",
    })
  })

  it("does not count a package update that an earlier scan has already seen", async () => {
    const { asset, alerts } = await setup(["CVE-2026-3004"])
    await prisma.alertEvent.create({
      data: { alertId: alerts[0].id, type: "package_changed", data: {}, createdAt: new Date(Date.now() - 3 * DAY) },
    })
    await prisma.scanJob.create({ data: { assetId: asset.id, status: "completed", completedAt: new Date(Date.now() - DAY) } })

    expect((await scanAsset(asset.id)).resolvedAlerts).toBe(0)
    expect((await prisma.alert.findUniqueOrThrow({ where: { id: alerts[0].id } })).status).toBe("open")
  })

  it("keeps open, and says so, when a large share of the asset's alerts would close at once", async () => {
    const ids = Array.from({ length: 12 }, (_, i) => `CVE-2026-31${String(i).padStart(2, "0")}`)
    const { asset } = await setup(ids, { missingSince: new Date(Date.now() - MISSING_GRACE_MS - DAY) })

    const result = await scanAsset(asset.id)
    expect(result).toMatchObject({ resolvedAlerts: 0, heldAlerts: 12 })
    expect(await prisma.alert.count({ where: { assetId: asset.id, status: "open" } })).toBe(12)
    expect((await prisma.scanJob.findFirstOrThrow({ where: { assetId: asset.id }, orderBy: { createdAt: "desc" } })).heldAlerts).toBe(12)
    expect(mockedSlack).toHaveBeenCalledWith(expect.objectContaining({ triggerType: "scan_held" }))

    // The next scan holds them again, but does not send the same warning twice.
    mockedSlack.mockClear()
    expect((await scanAsset(asset.id)).heldAlerts).toBe(12)
    expect(mockedSlack).not.toHaveBeenCalled()
  })
})

describe("scanAsset — Windows Server roles the server does not run", () => {
  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset()
    mockedSearchByCPE.mockReset().mockResolvedValue(NO_CPE_RESULTS)
    mockedSlack.mockClear()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  const finding = (id: string, requiresFeatures?: string[]) => ({
    id, externalId: id, source: "advisory-microsoft", sources: ["advisory-microsoft"],
    severity: "HIGH", cvssScore: 8.8, cvssVector: null, summary: null, publishedAt: null,
    approximateMatch: false, isKev: false, epssScore: null, epssPercentile: null, fixedVersion: "10.0.20348.5761",
    distroPriority: "Important", ...(requiresFeatures && { requiresFeatures }),
  })
  const answer = [{
    package: "Windows Server 2022", version: "10.0.20348.5622", ecosystem: "advisory", total: 3, truncated: false,
    vulnerabilities: [
      finding("CVE-2026-9001", ["DNS-Server-Full-Role"]), // a role this server does not run
      finding("CVE-2026-9002", ["DHCPServer"]), // a role it runs
      finding("CVE-2026-9003"), // the OS itself
    ],
  }]

  async function setup(windowsFeatures: string[]) {
    const asset = await createAsset()
    const pkg = await prisma.package.create({
      data: {
        assetId: asset.id, name: "Windows Server 2022", version: "10.0.20348.5622", rawVersion: "10.0.20348.5622",
        ecosystem: "advisory", source: "sbom", deps: [], windowsFeatures,
      },
    })
    mockedBatchSearch.mockResolvedValue(answer)
    return { asset, pkg }
  }
  const alertOf = (externalId: string) => prisma.alert.findFirstOrThrow({ where: { externalId } })

  it("raises a finding in a role the server does not run as not affected, without announcing it", async () => {
    const { asset } = await setup(["NetFx4", "DHCPServer"])
    await scanAsset(asset.id)

    expect(await alertOf("CVE-2026-9001")).toMatchObject({
      status: "ignored", ignoreReason: "not_affected", vexJustification: "code_not_present", notApplicableByScan: true,
    })
    expect(await alertOf("CVE-2026-9002")).toMatchObject({ status: "open", notApplicableByScan: false })
    expect(await alertOf("CVE-2026-9003")).toMatchObject({ status: "open", notApplicableByScan: false })

    const announced = mockedSlack.mock.calls.flatMap(([arg]) => (arg.triggerType === "detected" ? arg.alerts : []))
    expect(announced.map((a: { externalId: string }) => a.externalId).sort()).toEqual(["CVE-2026-9002", "CVE-2026-9003"])
  })

  it("treats every finding as applying when the installed features are unknown", async () => {
    const { asset } = await setup([])
    await scanAsset(asset.id)
    expect((await prisma.alert.findMany({ where: { status: "open" } })).length).toBe(3)
  })

  it("sets aside an open alert once the features are known, and reopens it once the role is installed", async () => {
    const { asset, pkg } = await setup([])
    await scanAsset(asset.id)
    expect((await alertOf("CVE-2026-9001")).status).toBe("open")

    await prisma.package.update({ where: { id: pkg.id }, data: { windowsFeatures: ["NetFx4"] } })
    await scanAsset(asset.id)
    expect(await alertOf("CVE-2026-9001")).toMatchObject({ status: "ignored", notApplicableByScan: true })

    await prisma.package.update({ where: { id: pkg.id }, data: { windowsFeatures: ["NetFx4", "DNS-Server-Full-Role"] } })
    await scanAsset(asset.id)
    expect(await alertOf("CVE-2026-9001")).toMatchObject({
      status: "open", ignoreReason: null, vexJustification: null, notApplicableByScan: false,
    })
  })

  it("leaves alone an alert a person decided on", async () => {
    const { asset, pkg } = await setup(["NetFx4"])
    await scanAsset(asset.id)
    // A person reviews the set-aside alert and keeps it ignored by their own call.
    const alert = await alertOf("CVE-2026-9001")
    await prisma.alert.update({ where: { id: alert.id }, data: { ignoreReason: "false_positive", vexJustification: null, notApplicableByScan: false } })

    await prisma.package.update({ where: { id: pkg.id }, data: { windowsFeatures: ["NetFx4", "DNS-Server-Full-Role"] } })
    await scanAsset(asset.id)
    expect(await alertOf("CVE-2026-9001")).toMatchObject({ status: "ignored", ignoreReason: "false_positive" })
  })
})

describe("scanAsset — packages heretix-api cut short", () => {
  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset()
    mockedSearchByCPE.mockReset().mockResolvedValue(NO_CPE_RESULTS)
    mockedSlack.mockClear()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  const finding = (id: string) => ({
    id, externalId: id, source: "red-hat-vex", sources: ["red-hat-vex"],
    severity: "HIGH", cvssScore: 7.5, cvssVector: null, summary: null, publishedAt: null,
    approximateMatch: false, isKev: false, epssScore: null, epssPercentile: null, fixedVersion: null,
  })
  const answer = (name: string, n: number, extra: Record<string, unknown> = {}) => [{
    package: name, version: "1.0-1", ecosystem: "Red Hat:9",
    vulnerabilities: Array.from({ length: n }, (_, i) => finding(`CVE-2026-${name}-${i}`)),
    ...extra,
  }]

  async function setup(...names: string[]) {
    const asset = await createAsset()
    for (const name of names) {
      await prisma.package.create({
        data: { assetId: asset.id, name, version: "1.0-1", rawVersion: "1.0-1", ecosystem: "Red Hat:9", source: "sbom", deps: [] },
      })
    }
    return asset
  }
  const pkgOf = (assetId: string, name: string) => prisma.package.findFirstOrThrow({ where: { assetId, name } })

  it("records the packages heretix-api cut short, and how many matched", async () => {
    const asset = await setup("kernel", "bash")
    mockedBatchSearch.mockResolvedValue([
      ...answer("kernel", 5, { total: 6122, truncated: true }),
      ...answer("bash", 3, { total: 3, truncated: false }),
    ])

    const result = await scanAsset(asset.id)

    expect(result.cutPackages).toBe(1)
    expect(await pkgOf(asset.id, "kernel")).toMatchObject({ findingsCut: true, findingsMatched: 6122, findingsReturned: 5 })
    expect(await pkgOf(asset.id, "bash")).toMatchObject({ findingsCut: false, findingsMatched: null, findingsReturned: null })
    const job = await prisma.scanJob.findFirstOrThrow({ where: { assetId: asset.id }, orderBy: { createdAt: "desc" } })
    expect(job.cutPackages).toBe(1)
  })

  it("clears the mark once a scan is no longer cut", async () => {
    const asset = await setup("kernel")
    mockedBatchSearch.mockResolvedValue(answer("kernel", 5, { total: 6122, truncated: true }))
    await scanAsset(asset.id)
    expect((await pkgOf(asset.id, "kernel")).findingsCut).toBe(true)

    mockedBatchSearch.mockResolvedValue(answer("kernel", 4, { total: 4, truncated: false }))
    const result = await scanAsset(asset.id)

    expect(result.cutPackages).toBe(0)
    expect(await pkgOf(asset.id, "kernel")).toMatchObject({ findingsCut: false, findingsMatched: null, findingsReturned: null })
  })

  it("treats an answer of 500 from a heretix-api that sends no flag as cut, without a total", async () => {
    const asset = await setup("kernel")
    mockedBatchSearch.mockResolvedValue(answer("kernel", 500))

    await scanAsset(asset.id)

    expect(await pkgOf(asset.id, "kernel")).toMatchObject({ findingsCut: true, findingsMatched: null, findingsReturned: 500 })
  })
})

describe("scanAsset: ecosystems heretix-api has no data for", () => {
  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset().mockResolvedValue([])
    mockedSearchByCPE.mockReset().mockResolvedValue(NO_CPE_RESULTS)
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  // What heretix-api answers when nothing is loaded for npm: empty results, and the coverage.
  function answerNoData(ecosystem: string, packages: number) {
    mockedBatchSearch.mockImplementation(async (sent: { package: string; version: string; ecosystem?: string }[], onCoverage?: (n: unknown) => void) => {
      onCoverage?.([{ ecosystem, packages }])
      return sent.map((p) => ({ package: p.package, version: p.version, ecosystem: p.ecosystem, vulnerabilities: [], total: 0, truncated: false }))
    })
  }

  async function setup() {
    const asset = await createAsset()
    for (const [name, version, ecosystem] of [["lodash", "4.17.20", "npm"], ["curl", "8.0.0", "Debian:13"]]) {
      await prisma.package.create({ data: { assetId: asset.id, name, version, rawVersion: version, ecosystem, source: "sbom", deps: [] } })
      await prisma.alert.create({
        data: { assetId: asset.id, packageName: name, packageVersion: version, ecosystem, externalId: `CVE-2026-${name === "curl" ? "9002" : "9001"}`, sources: ["osv"], status: "open" },
      })
    }
    return asset
  }

  it("records them on the scan, and leaves the alerts of their packages alone", async () => {
    const asset = await setup()
    answerNoData("npm", 1)
    // Both packages come back empty; only the npm one is empty because nothing is loaded.
    await scanAsset(asset.id)

    const job = await prisma.scanJob.findFirstOrThrow({ where: { assetId: asset.id }, orderBy: { createdAt: "desc" } })
    expect(job.noDataEcosystems).toEqual([{ ecosystem: "npm", packages: 1 }])

    // The Debian alert starts its grace period, as an alert missing from a complete answer does;
    // the npm one is not touched at all, so it can never be closed on an empty answer.
    const npm = await prisma.alert.findFirstOrThrow({ where: { assetId: asset.id, packageName: "lodash" } })
    const deb = await prisma.alert.findFirstOrThrow({ where: { assetId: asset.id, packageName: "curl" } })
    expect(npm.missingSince).toBeNull()
    expect(deb.missingSince).not.toBeNull()
  })

  it("records a build heretix-api cannot judge, and leaves its alerts alone", async () => {
    const asset = await createAsset()
    const [name, version, ecosystem] = ["Microsoft Exchange Server", "15.2.1748.10", "advisory"]
    await prisma.package.create({ data: { assetId: asset.id, name, version, rawVersion: version, ecosystem, source: "windows-files", deps: [] } })
    await prisma.alert.create({
      data: { assetId: asset.id, packageName: name, packageVersion: version, ecosystem, externalId: "CVE-2026-9003", sources: ["osv"], status: "open" },
    })
    const unknown = { package: name, version, reason: "no fix on record" }
    mockedBatchSearch.mockImplementation(async (sent: { package: string; version: string; ecosystem?: string }[], onCoverage?: (n: unknown, u: unknown) => void) => {
      onCoverage?.([], [unknown])
      return sent.map((p) => ({ package: p.package, version: p.version, ecosystem: p.ecosystem, vulnerabilities: [], total: 0, truncated: false }))
    })
    await scanAsset(asset.id)

    const job = await prisma.scanJob.findFirstOrThrow({ where: { assetId: asset.id }, orderBy: { createdAt: "desc" } })
    expect(job.unknownBuilds).toEqual([unknown])
    // An empty answer for it says nothing, so the alert never starts to close.
    const alert = await prisma.alert.findFirstOrThrow({ where: { assetId: asset.id } })
    expect(alert.missingSince).toBeNull()
    expect(alert.status).toBe("open")
  })

  it("does not send a runtime a scanner listed outside any package manager, and says it was not scanned", async () => {
    const asset = await createAsset()
    for (const [name, version, ecosystem] of [["lodash", "4.17.20", "npm"], ["node", "22.23.5", "generic"], ["pear.php.net/PEAR", "1.10.18", "pear"]]) {
      await prisma.package.create({ data: { assetId: asset.id, name, version, rawVersion: version, ecosystem, source: "sbom", deps: [] } })
    }
    await scanAsset(asset.id)

    const sent = mockedBatchSearch.mock.calls.flatMap((c) => c[0] as { package: string; ecosystem?: string }[])
    expect(sent.map((p) => p.package)).toEqual(["lodash"])
    const job = await prisma.scanJob.findFirstOrThrow({ where: { assetId: asset.id }, orderBy: { createdAt: "desc" } })
    expect(job.status).toBe("completed")
    expect(job.noDataEcosystems).toEqual([{ ecosystem: "generic", packages: 1 }, { ecosystem: "pear", packages: 1 }])
  })

  it("records nothing when every ecosystem has data, or when heretix-api does not say", async () => {
    const asset = await setup()
    await scanAsset(asset.id)
    const job = await prisma.scanJob.findFirstOrThrow({ where: { assetId: asset.id } })
    expect(job.noDataEcosystems).toBeNull()
  })
})

describe("scanAsset: a host with more new alerts than one bulk insert writes", () => {
  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset().mockResolvedValue([])
    mockedSearchByCPE.mockReset().mockResolvedValue(NO_CPE_RESULTS)
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("saves every alert and its detected event", async () => {
    const asset = await createAsset()
    await prisma.package.create({
      data: { assetId: asset.id, name: "kernel-core", version: "5.14.0-1", rawVersion: "5.14.0-1", ecosystem: "AlmaLinux:9", source: "sbom", deps: [] },
    })
    const count = WRITE_SLICE * 2 + 37
    mockedBatchSearch.mockResolvedValue([{
      package: "kernel-core", version: "5.14.0-1", ecosystem: "AlmaLinux:9", total: count, truncated: false,
      vulnerabilities: Array.from({ length: count }, (_, i) => ({
        id: `CVE-2026-${String(10_000 + i)}`, externalId: `CVE-2026-${String(10_000 + i)}`, source: "osv", sources: ["osv"],
        severity: "HIGH", cvssScore: 7.5, summary: "x".repeat(200),
      })),
    }])

    const result = await scanAsset(asset.id)

    expect(result.newAlerts).toBe(count)
    expect(await prisma.alert.count({ where: { assetId: asset.id } })).toBe(count)
    expect(await prisma.alertEvent.count({ where: { type: "detected", alert: { assetId: asset.id } } })).toBe(count)
  })

  it("leaves no alert without its detected event when the save stops part way, and the next scan adds the rest", async () => {
    const asset = await createAsset()
    await prisma.package.create({
      data: { assetId: asset.id, name: "kernel-core", version: "5.14.0-1", rawVersion: "5.14.0-1", ecosystem: "AlmaLinux:9", source: "sbom", deps: [] },
    })
    const count = WRITE_SLICE * 2 + 37
    mockedBatchSearch.mockResolvedValue([{
      package: "kernel-core", version: "5.14.0-1", ecosystem: "AlmaLinux:9", total: count, truncated: false,
      vulnerabilities: Array.from({ length: count }, (_, i) => ({
        id: `CVE-2026-${String(20_000 + i)}`, externalId: `CVE-2026-${String(20_000 + i)}`, source: "osv", sources: ["osv"], severity: "HIGH", cvssScore: 7.5,
      })),
    }])
    const realTransaction = prisma.$transaction.bind(prisma)
    let slices = 0
    const spy = vi.spyOn(prisma, "$transaction").mockImplementation(((arg: unknown) => {
      if (++slices === 2) return Promise.reject(new Error("database went away"))
      return (realTransaction as (a: unknown) => Promise<unknown>)(arg)
    }) as typeof prisma.$transaction)

    await expect(scanAsset(asset.id)).rejects.toThrow("database went away")
    spy.mockRestore()

    const saved = await prisma.alert.count({ where: { assetId: asset.id } })
    expect(saved).toBe(WRITE_SLICE)
    expect(await prisma.alert.count({ where: { assetId: asset.id, alertEvents: { none: { type: "detected" } } } })).toBe(0)

    await scanAsset(asset.id)
    expect(await prisma.alert.count({ where: { assetId: asset.id } })).toBe(count)
    expect(await prisma.alert.count({ where: { assetId: asset.id, alertEvents: { none: { type: "detected" } } } })).toBe(0)
  })
})

describe("scanAsset: scans started together", () => {
  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset().mockResolvedValue([])
    mockedSearchByCPE.mockReset().mockResolvedValue(NO_CPE_RESULTS)
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("take turns, so heretix-api sees one batch search at a time, and all finish", async () => {
    const assets = []
    for (let i = 0; i < 4; i++) {
      const a = await prisma.asset.create({ data: { name: `h${i}`, hostname: `h${i}`, osId: "debian", osVersionId: "13", osName: "Debian 13" } })
      await prisma.package.create({ data: { assetId: a.id, name: "lodash", version: "4.17.20", rawVersion: "4.17.20", ecosystem: "npm", source: "sbom", deps: [] } })
      assets.push(a)
    }
    let inFlight = 0
    let peak = 0
    mockedBatchSearch.mockImplementation(async (sent: { package: string; version: string }[]) => {
      inFlight++
      peak = Math.max(peak, inFlight)
      await new Promise((r) => setTimeout(r, 20))
      inFlight--
      return sent.map((p) => ({ package: p.package, version: p.version, ecosystem: "npm", total: 1, truncated: false,
        vulnerabilities: [{ id: "CVE-2026-7777", externalId: "CVE-2026-7777", source: "osv", sources: ["osv"], severity: "HIGH" }] }))
    })

    const results = await Promise.all(assets.map((a) => scanAsset(a.id)))

    expect(peak).toBe(1)
    expect(results.map((r) => r.newAlerts)).toEqual([1, 1, 1, 1])
    expect(await prisma.scanJob.count({ where: { status: "completed" } })).toBe(4)
  })
})

describe("scanAsset — unfixed findings left out", () => {
  const finding = (id: string) => ({ id, externalId: id, source: "red-hat-vex", severity: "MEDIUM", fixStatus: "deferred" })
  const answer = (found: string[], leftOut: string[] = [], truncated = false) => [{
    package: "openssl", version: "1:1.1.1k-19.el8_10", ecosystem: "Red Hat:8",
    vulnerabilities: found.map(finding), total: found.length, truncated,
    ...(leftOut.length > 0 && { excluded: leftOut.length, excludedIds: leftOut }),
  }]

  async function setup(setting?: "true" | "false") {
    const asset = await createAsset()
    await prisma.package.create({ data: { assetId: asset.id, name: "openssl", version: "1:1.1.1k-19.el8_10", ecosystem: "Red Hat:8", rawVersion: "1:1.1.1k-19.el8_10", source: "sbom", deps: [] } })
    if (setting) await prisma.setting.create({ data: { key: "EXCLUDE_UNFIXED_FINDINGS", value: setting } })
    return asset
  }
  const turn = (value: "true" | "false") => prisma.setting.upsert({
    where: { key: "EXCLUDE_UNFIXED_FINDINGS" }, create: { key: "EXCLUDE_UNFIXED_FINDINGS", value }, update: { value },
  })
  const alerts = async () => Object.fromEntries((await prisma.alert.findMany()).map((a) => [a.externalId, a]))

  beforeEach(async () => {
    await resetDb()
    mockedBatchSearch.mockReset().mockResolvedValue([])
    mockedSearchByCPE.mockReset().mockResolvedValue(NO_CPE_RESULTS)
  })

  it("asks heretix-api to leave them out only while the setting is on", async () => {
    const asset = await setup()
    await scanAsset(asset.id)
    expect(mockedBatchSearch.mock.calls[0][2]).toEqual({ excludeUnfixed: false })

    await turn("true")
    await scanAsset(asset.id)
    expect(mockedBatchSearch.mock.calls[1][2]).toEqual({ excludeUnfixed: true })
  })

  it("resolves the open alerts named as left out at once, and counts them on the scan", async () => {
    const asset = await setup()
    mockedBatchSearch.mockResolvedValue(answer(["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]))
    await scanAsset(asset.id)
    await prisma.alert.updateMany({ where: { externalId: "CVE-2026-0002" }, data: { status: "in_progress" } })

    await turn("true")
    // Cut short as well: a named finding is known to be left out all the same.
    mockedBatchSearch.mockResolvedValue(answer(["CVE-2026-0001"], ["CVE-2026-0002", "CVE-2026-0003"], true))
    const result = await scanAsset(asset.id)

    expect(result.resolvedAlerts).toBe(1)
    const byId = await alerts()
    expect(byId["CVE-2026-0001"].status).toBe("open")
    expect(byId["CVE-2026-0002"].status).toBe("in_progress")
    expect(byId["CVE-2026-0002"].missingSince).toBeNull()
    expect(byId["CVE-2026-0003"]).toMatchObject({
      status: "resolved", resolveReason: "Auto-resolved: left out by the unfixed findings setting",
    })
    const job = await prisma.scanJob.findFirstOrThrow({ orderBy: { createdAt: "desc" } })
    expect(job.excludedFindings).toBe(2)
  })

  it("reopens them once the setting is off, without announcing it", async () => {
    const asset = await setup()
    mockedBatchSearch.mockResolvedValue(answer(["CVE-2026-0003"]))
    await scanAsset(asset.id)
    await turn("true")
    mockedBatchSearch.mockResolvedValue(answer([], ["CVE-2026-0003"]))
    await scanAsset(asset.id)

    await turn("false")
    mockedBatchSearch.mockResolvedValue(answer(["CVE-2026-0003"]))
    await scanAsset(asset.id)

    const alert = (await alerts())["CVE-2026-0003"]
    expect(alert).toMatchObject({ status: "open", resolvedAt: null, resolveReason: null })
    const events = await prisma.alertEvent.findMany({ where: { alertId: alert.id, type: "status_changed" }, orderBy: { createdAt: "asc" } })
    expect(events.map((e) => (e.data as { to: string }).to)).toEqual(["resolved", "open"])
  })
})

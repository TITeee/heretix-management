import { describe, it, expect } from "vitest"
import { buildRemediationPlan } from "./remediation"
import { buildPlanDocument, type PlanAlert, type PlanAsset, type PlanPackage } from "./remediation-plan"
import { planData, PLAN_DATA_SCHEMA } from "./remediation-plan-json"

const host: PlanAsset = { name: "web-01", hostname: "web-01", assetType: "host", osName: "Debian 12", scannedAt: new Date("2026-11-28T00:00:00Z"), inventoryAt: new Date("2026-11-20T00:00:00Z"), sbomTool: "heretix-cli 0.12.0" }
const now = new Date("2026-11-29T00:00:00Z")

let n = 0
function alert(p: Partial<PlanAlert>): PlanAlert {
  n++
  return {
    id: `a${n}`, externalId: `CVE-2026-${1000 + n}`, packageName: "libssl3", packageVersion: "3.0.11-1~deb12u2",
    ecosystem: "Debian:12", sourcePackage: "openssl", fixedVersion: "3.0.15-1~deb12u1", fixStatus: null,
    severity: "HIGH", cvssScore: 7.5, isKev: false, summary: "A flaw.", approximateMatch: false, distroPriority: null, ...p,
  }
}
function pkg(p: Partial<PlanPackage>): PlanPackage {
  return { name: "libssl3", version: "3.0.11-1~deb12u2", ecosystem: "Debian:12", source: "dpkg", sourcePackage: "openssl", sourceVersion: "3.0.11-1~deb12u2", direct: false, inUse: true, usedBy: ["nginx.service", "bash"], ...p }
}
function doc(alerts: PlanAlert[], packages: PlanPackage[], asset = host) {
  const plan = buildRemediationPlan(alerts, packages.map((p) => ({ ...p, deps: [] })))
  return buildPlanDocument({ asset, plan, alerts, packages, workarounds: new Map(), generatedAt: now })
}

describe("planData", () => {
  it("lists an OS update as data: packages, versions to reach, findings, restarts, and no command", () => {
    const d = planData(doc([alert({}), alert({ isKev: true, severity: "CRITICAL" })], [pkg({}), pkg({ name: "openssl" })]), "asset-1")
    expect(d.schema).toBe(PLAN_DATA_SCHEMA)
    // heretix-cli reports a run that applied nothing only when told that it is taken.
    expect(d.takesChecks).toBe(true)
    expect(d.asset).toMatchObject({ id: "asset-1", hostname: "web-01", osName: "Debian 12", scannedAt: "2026-11-28T00:00:00.000Z" })
    expect(d.generatedAt).toBe("2026-11-29T00:00:00.000Z")
    expect(d).toMatchObject({ alertCount: 2, kevCount: 1 })
    expect(d.steps).toHaveLength(1)
    expect(d.steps[0]).toMatchObject({
      sourcePackage: "openssl",
      manager: "apt",
      packages: ["libssl3", "openssl"],
      fix: { debSourceVersion: "3.0.15-1~deb12u1" },
      findings: { total: 2, kev: 1, maxSeverity: "critical" },
      reboot: false,
      restart: { known: true, services: ["nginx.service"], processes: ["bash"] },
    })
    expect(d.steps[0].installed.map((p) => p.name)).toEqual(["libssl3", "openssl"])
    // The data carries no command, only what a cli needs to build its own.
    expect(JSON.stringify(d)).not.toMatch(/apt-get|dnf upgrade|--only-upgrade/)
  })

  it("puts the step with a KEV finding first, then the worse severity", () => {
    const alerts = [
      alert({ packageName: "libcurl4", sourcePackage: "curl", severity: "CRITICAL" }),
      alert({ packageName: "libssl3", sourcePackage: "openssl", severity: "MEDIUM", isKev: true }),
      alert({ packageName: "zlib1g", sourcePackage: "zlib", severity: "HIGH" }),
    ]
    const packages = [pkg({ name: "libcurl4", sourcePackage: "curl" }), pkg({}), pkg({ name: "zlib1g", sourcePackage: "zlib" })]
    expect(planData(doc(alerts, packages), "a").steps.map((s) => s.sourcePackage)).toEqual(["openssl", "curl", "zlib"])
  })

  it("counts what a host cannot take as an OS update, and lists nothing for an image", () => {
    const noFix = alert({ packageName: "gawk", sourcePackage: null, fixedVersion: null, fixStatus: "deferred" })
    const d = planData(doc([alert({}), noFix], [pkg({}), pkg({ name: "gawk", sourcePackage: null })]), "a")
    expect(d.steps).toHaveLength(1)
    expect(d.notApplied.noFix).toBe(1)
    const image = planData(doc([alert({})], [pkg({})], { ...host, assetType: "docker_image" }), "a")
    expect(image.steps).toEqual([])
    expect(image.notApplied.osUpdatesWithoutPackages).toBe(1)
  })
})

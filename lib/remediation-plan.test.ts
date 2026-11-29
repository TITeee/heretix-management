import { describe, it, expect } from "vitest"
import { buildRemediationPlan } from "./remediation"
import { buildPlanDocument, dependencyCommandHints, isSafeToken, type OsUpdateItem, type PlanAlert, type PlanAsset, type PlanPackage } from "./remediation-plan"
import { renderPlanMarkdown, mdFence, mdText } from "./remediation-plan-md"
import { renderPlanScript } from "./remediation-plan-sh"

const host: PlanAsset = { name: "web-01", hostname: "web-01", assetType: "host", osName: "Debian 12", scannedAt: new Date("2026-11-28T00:00:00Z"), sbomTool: "heretix-cli 0.9.0" }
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
  return { name: "libssl3", version: "3.0.11-1~deb12u2", ecosystem: "Debian:12", source: "dpkg", sourcePackage: "openssl", sourceVersion: "3.0.11-1~deb12u2", direct: false, inUse: true, usedBy: ["nginx.service"], ...p }
}

function doc(alerts: PlanAlert[], packages: PlanPackage[], asset = host, extra: Partial<Parameters<typeof buildPlanDocument>[0]> = {}) {
  const plan = buildRemediationPlan(alerts, packages.map((p) => ({ ...p, deps: [] })))
  return buildPlanDocument({ asset, plan, alerts, packages, workarounds: new Map(), generatedAt: now, ...extra })
}

describe("buildPlanDocument: OS update", () => {
  const alerts = [alert({}), alert({ packageName: "openssl", isKev: true })]
  const packages = [pkg({}), pkg({ name: "openssl", usedBy: ["postfix.service"] })]

  it("updates every installed binary of the source package together, and lists the services to restart", () => {
    const d = doc(alerts, packages)
    const item = d.items[0] as OsUpdateItem
    expect(item.kind).toBe("os_update")
    expect(item.manager).toBe("apt")
    expect(item.binaries.map((b) => b.name)).toEqual(["libssl3", "openssl"])
    expect(item.restart).toEqual({ known: true, services: ["nginx.service", "postfix.service"] })
    expect(item.debSourceFix).toBe("3.0.15-1~deb12u1")
    expect(item.alerts[0].isKev).toBe(true)
    expect(d.checks[0]).toMatchObject({ level: "ok" })
    expect(item.checks.find((c) => c.text.startsWith("The target version"))?.level).toBe("ok")
  })

  it("updates a Debian kernel through its metapackage, says it needs a reboot, and leaves the old kernel to remove", () => {
    const k = [alert({ packageName: "linux-image-6.1.0-18-amd64", sourcePackage: "linux", packageVersion: "6.1.76-1", fixedVersion: "6.1.94-1" })]
    const packages = [
      pkg({ name: "linux-image-6.1.0-18-amd64", sourcePackage: "linux", version: "6.1.76-1", inUse: null, usedBy: [] }),
      pkg({ name: "linux-image-amd64", sourcePackage: "linux-signed-amd64", version: "6.1.76-1", inUse: null, usedBy: [] }),
    ]
    const d = doc(k, packages)
    const item = d.items[0] as OsUpdateItem
    expect(item.reboot).toBe(true)
    expect(item.updatePackages).toEqual(["linux-image-amd64"])
    expect(item.debSourceFix).toBeNull()
    expect(item.checks.some((c) => c.level === "attention" && c.text.includes("reboot"))).toBe(true)
    expect(item.checks.some((c) => c.text.includes("apt-get autoremove --purge"))).toBe(true)
    // A reboot is the restart: no "no restart needed" beside it.
    expect(item.checks.some((c) => c.text.includes("no restart is known"))).toBe(false)
    const md = renderPlanMarkdown(d)
    expect(md).toContain("apt-get install --only-upgrade -y 'linux-image-amd64'")
    expect(md).not.toContain("--only-upgrade -y 'linux-image-6.1.0-18-amd64'")
    expect(md).toContain("uname -r")
  })

  it("leaves the commands out of a Debian kernel update with no metapackage to bring the new kernel in", () => {
    const k = [alert({ packageName: "linux-image-6.1.0-18-amd64", sourcePackage: "linux", packageVersion: "6.1.76-1", fixedVersion: "6.1.94-1" })]
    const d = doc(k, [pkg({ name: "linux-image-6.1.0-18-amd64", sourcePackage: "linux", version: "6.1.76-1" })])
    const item = d.items[0] as OsUpdateItem
    expect(item.updatePackages).toEqual([])
    expect(item.checks.some((c) => c.level === "attention" && c.text.includes("no kernel metapackage"))).toBe(true)
    expect(renderPlanScript(d)).toContain("No OS package update to run on this host.")
  })

  it("says when the SBOM does not know what runs", () => {
    const item = doc([alert({})], [pkg({ inUse: null, usedBy: [] })]).items[0]
    expect(item.checks.some((c) => c.level === "warning" && c.text.includes("needs-restarting"))).toBe(true)
  })

  it("warns on a major version change", () => {
    const a = [alert({ packageName: "nodejs", sourcePackage: "nodejs", packageVersion: "18.19.0-1", fixedVersion: "20.11.1-1" })]
    const item = doc(a, [pkg({ name: "nodejs", sourcePackage: "nodejs", version: "18.19.0-1" })]).items[0]
    expect(item.checks.some((c) => c.level === "warning" && c.text.includes("major version 18 to 20"))).toBe(true)
  })

  it("keeps a package name a shell would read specially out of the commands", () => {
    const evil = "libx;rm -rf /"
    const a = [alert({ packageName: evil })]
    const d = doc(a, [pkg({ name: evil })])
    const item = d.items[0] as OsUpdateItem
    expect(item.binaries.map((b) => b.name)).not.toContain(evil)
    expect(item.unsafeBinaries).toEqual([evil])
    expect(renderPlanScript(d)).not.toContain("rm -rf")
  })

  it("picks the package manager from the ecosystem", () => {
    const rhel = doc([alert({ ecosystem: "Red Hat:9", packageName: "openssl-libs", packageVersion: "1:3.0.7-24.el9", fixedVersion: "1:3.0.7-27.el9" })],
      [pkg({ name: "openssl-libs", ecosystem: "Red Hat:9", version: "1:3.0.7-24.el9" })]).items[0] as OsUpdateItem
    expect(rhel.manager).toBe("dnf")
    expect(rhel.debSourceFix).toBeNull()
  })
})

describe("buildPlanDocument: other groups", () => {
  it("makes a dependency upgrade with an example command, quoted", () => {
    const a = [alert({ packageName: "lodash", packageVersion: "4.17.20", ecosystem: "npm", sourcePackage: null, fixedVersion: "4.17.21" })]
    const d = doc(a, [pkg({ name: "lodash", version: "4.17.20", ecosystem: "npm", sourcePackage: null, direct: true })])
    expect(d.items[0]).toMatchObject({ kind: "direct_upgrade", commandHints: ["npm install 'lodash@4.17.21'"] })
    expect(dependencyCommandHints("direct_upgrade", "crates.io", [{ package: "serde", from: "1.0.1", version: "1.0.2" }], [])).toEqual(["cargo update -p 'serde' --precise '1.0.2'"])
  })

  it("drafts a product change with the workarounds verbatim and the rollback left to fill in", () => {
    const a = [alert({ packageName: "FortiOS", packageVersion: "7.2.5", ecosystem: "", sourcePackage: null, fixedVersion: "7.2.8" })]
    const packages = [pkg({ name: "FortiOS", version: "7.2.5", ecosystem: "", source: "manual", sourcePackage: null })]
    const plan = buildRemediationPlan(a, packages.map((p) => ({ ...p, deps: [] })))
    const key = plan.actions[0].key
    const workarounds = new Map([[key, { byAlert: new Map([[a[0].id, [{ text: "Disable SSL-VPN.\n```\nrm", sources: ["fortinet FG-IR-26-001"] }]]]), omitted: 3, failed: 0 }]])
    const d = buildPlanDocument({ asset: host, plan, alerts: a, packages, workarounds, generatedAt: now })
    expect(d.items[0]).toMatchObject({ kind: "product_update", workaroundsOmitted: 3 })
    expect(d.items[0].checks.some((c) => c.text.includes("rollback"))).toBe(true)
    const md = renderPlanMarkdown(d)
    expect(md).toContain("| Rollback | (to fill in")
    // The workaround's own fence cannot close the block it is shown in.
    expect(md).toContain("````text\nDisable SSL-VPN.\n```\nrm\n````")
  })

  it("lists the no-fix findings with the facts about their packages", () => {
    const a = [alert({ fixedVersion: null, fixStatus: "will_not_fix", packageName: "libtiff6", sourcePackage: "tiff" })]
    const d = doc(a, [pkg({ name: "libtiff6", sourcePackage: "tiff", direct: true, inUse: false })])
    expect(d.items[0]).toMatchObject({ kind: "no_fix", title: "No fix available: Will not fix", notDependedOn: ["libtiff6"], notInUse: ["libtiff6"] })
  })

  it("covers one group alone when asked", () => {
    const a = [alert({}), alert({ packageName: "lodash", packageVersion: "4.17.20", ecosystem: "npm", sourcePackage: null, fixedVersion: "4.17.21" })]
    const packages = [pkg({}), pkg({ name: "lodash", version: "4.17.20", ecosystem: "npm", sourcePackage: null, direct: true })]
    const plan = buildRemediationPlan(a, packages.map((p) => ({ ...p, deps: [] })))
    const key = plan.actions.find((g) => g.kind === "direct_upgrade")!.key
    const d = buildPlanDocument({ asset: host, plan, alerts: a, packages, workarounds: new Map(), generatedAt: now, only: { section: "actions", key } })
    expect(d.items.map((i) => i.kind)).toEqual(["direct_upgrade"])
    expect(d.alertCount).toBe(1)
    expect(d.checks[0].level).toBe("ok")
  })
})

describe("renderPlanMarkdown", () => {
  it("escapes text from the data so it cannot become markup", () => {
    expect(mdText("<script>alert(1)</script> | [x](javascript:y)")).toBe("\\<script\\>alert(1)\\</script\\> \\| \\[x\\](javascript:y)")
    expect(mdFence("a ``` b")).toBe("````\na ``` b\n````")
  })

  it("writes the commands, the checks and how to verify", () => {
    const md = renderPlanMarkdown(doc([alert({})], [pkg({})]))
    expect(md).toContain("# Remediation plan (Beta): web-01")
    expect(md).toContain("> **Beta.**")
    expect(md).toContain("3.0.15-1~deb12u1")
    expect(md).toContain("apt-get install --only-upgrade --simulate 'libssl3'")
    expect(md).toContain("dpkg --compare-versions")
    expect(md).toContain("Restart the services that had these packages loaded at the scan: nginx.service")
    expect(md).toContain("heretix-cli upload sbom.json --hostname 'web-01'")
    expect(md).not.toContain("—")
  })

  it("tells an image to be rebuilt rather than updated in place", () => {
    const md = renderPlanMarkdown(doc([alert({})], [pkg({})], { ...host, assetType: "docker_image" }))
    expect(md).toContain("docker build --pull --no-cache")
    expect(md).toContain("RUN apt-get update && apt-get install -y --only-upgrade libssl3")
    expect(md).not.toContain("apt-get install --only-upgrade --simulate")
  })
})

describe("renderPlanMarkdown: a large group", () => {
  it("lists the most urgent findings of a group and counts the rest", () => {
    const many = Array.from({ length: 150 }, (_, i) => alert({ externalId: `CVE-2026-${20000 + i}`, isKev: i === 149 }))
    const md = renderPlanMarkdown(doc(many, [pkg({})]))
    expect(md).toContain("150 findings: the 100 most urgent are listed, and 50 more are on the asset's Remediation tab.")
    // KEV first, so the one KEV finding is among those listed.
    expect(md).toContain("CVE-2026-20149")
    expect(md.match(/^\| CVE-2026-2\d{4} /gm)).toHaveLength(100)
  })
})

describe("renderPlanScript", () => {
  it("checks by default, stops on another host, and never restarts or reboots", () => {
    const sh = renderPlanScript(doc([alert({})], [pkg({})]))
    expect(sh.startsWith("#!/bin/sh\n")).toBe(true)
    expect(sh).toContain("# Beta: this export is new.")
    expect(sh).toContain('MODE="${MODE:-check}"')
    expect(sh).toContain("PLAN_HOST='web-01'")
    expect(sh).toContain("apt-get install --only-upgrade -y 'libssl3'")
    expect(sh).not.toMatch(/systemctl restart|reboot\s*$|shutdown/m)
    expect(sh).toContain("Restart: nginx.service")
  })

  it("keeps line breaks in data out of the script", () => {
    const sh = renderPlanScript(doc([alert({ packageName: "libssl3" })], [pkg({})], { ...host, hostname: "web-01\nrm -rf /" }))
    expect(sh).not.toMatch(/^rm -rf/m)
  })
})

describe("isSafeToken", () => {
  it("takes package names and versions of dpkg, rpm and apk, and nothing a shell reads", () => {
    for (const ok of ["libssl3", "openssl-libs", "1:3.0.7-24.el9", "3.0.11-1~deb12u2", "g++", "libstdc++6", "python3.11"]) expect(isSafeToken(ok), ok).toBe(true)
    for (const bad of ["a b", "a;b", "$(x)", "`x`", "a'b", "-rf", "a\nb", ""]) expect(isSafeToken(bad), bad).toBe(false)
  })
})

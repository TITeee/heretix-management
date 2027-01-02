import { spawnSync } from "node:child_process"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it, expect } from "vitest"
import { buildRemediationPlan } from "./remediation"
import { buildPlanDocument, isSafeToken, type OsUpdateItem, type PlanAlert, type PlanAsset, type PlanPackage } from "./remediation-plan"
import { renderPlanMarkdown, mdFence, mdText } from "./remediation-plan-md"
import { planData } from "./remediation-plan-json"
import { renderPlanScript } from "./remediation-plan-sh"

const host: PlanAsset = { name: "web-01", hostname: "web-01", assetType: "host", osName: "Debian 12", scannedAt: new Date("2026-11-28T00:00:00Z"), inventoryAt: new Date("2026-11-20T00:00:00Z"), sbomTool: "heretix-cli 0.9.0" }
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
  it("lists the versions a dependency must reach, with no command to adapt", () => {
    const a = [alert({ packageName: "lodash", packageVersion: "4.17.20", ecosystem: "npm", sourcePackage: null, fixedVersion: "4.17.21" })]
    const d = doc(a, [pkg({ name: "lodash", version: "4.17.20", ecosystem: "npm", sourcePackage: null, direct: true })])
    expect(d.items[0]).toMatchObject({ kind: "direct_upgrade", upgradeTo: [{ package: "lodash", from: "4.17.20", version: "4.17.21" }] })
    const md = renderPlanMarkdown(d)
    expect(md).toContain("lodash: 4.17.20 to **4.17.21** or later")
    expect(md).not.toContain("npm install")
  })

  it("gives a product its target and its workarounds verbatim, with nothing left to fill in", () => {
    const a = [alert({ packageName: "FortiOS", packageVersion: "7.2.5", ecosystem: "", sourcePackage: null, fixedVersion: "7.2.8" })]
    const packages = [pkg({ name: "FortiOS", version: "7.2.5", ecosystem: "", source: "manual", sourcePackage: null })]
    const plan = buildRemediationPlan(a, packages.map((p) => ({ ...p, deps: [] })))
    const key = plan.actions[0].key
    const workarounds = new Map([[key, { byAlert: new Map([[a[0].id, [{ text: "Disable SSL-VPN.\n```\nrm", sources: ["fortinet FG-IR-26-001"] }]]]), omitted: 3, failed: 0 }]])
    const d = buildPlanDocument({ asset: host, plan, alerts: a, packages, workarounds, generatedAt: now })
    expect(d.items[0].kind).toBe("product_update")
    expect(d.items[0].checks.some((c) => c.text.includes("3 more finding(s) were not read"))).toBe(true)
    const md = renderPlanMarkdown(d)
    expect(md).not.toContain("to fill in")
    expect(md).toContain("FortiOS: 7.2.5 to **7.2.8** or later")
    // The workaround's own fence cannot close the block it is shown in.
    expect(md).toContain("````text\nDisable SSL-VPN.\n```\nrm\n````")
  })

  it("writes a workaround the vendor gives for many findings once, after the specific ones", () => {
    const stock = "Mitigation for this issue is either not available or the currently available options do not meet the Red Hat Product Security criteria."
    const a = [
      alert({ fixedVersion: null, fixStatus: "deferred", externalId: "CVE-2026-9001", isKev: true }),
      alert({ fixedVersion: null, fixStatus: "deferred", externalId: "CVE-2026-9002" }),
      alert({ fixedVersion: null, fixStatus: "deferred", externalId: "CVE-2026-9003" }),
    ]
    const plan = buildRemediationPlan(a, [{ ...pkg({}), deps: [] }])
    const vex = ["Red Hat VEX"]
    const byAlert = new Map([
      [a[0].id, [{ text: stock, sources: vex }]],
      [a[1].id, [{ text: stock, sources: vex }]],
      [a[2].id, [{ text: "Do not load untrusted web content.", sources: vex }]],
    ])
    const d = buildPlanDocument({ asset: host, plan, alerts: a, packages: [pkg({})], workarounds: new Map([[plan.noFix[0].key, { byAlert, omitted: 0, failed: 0 }]]), generatedAt: now })
    const item = d.items[0]
    expect(item.kind === "no_fix" && item.workarounds).toEqual([
      { text: "Do not load untrusted web content.", sources: vex, findings: ["CVE-2026-9003"] },
      { text: stock, sources: vex, findings: ["CVE-2026-9001", "CVE-2026-9002"] },
    ])
    const md = renderPlanMarkdown(d)
    expect(md.split(stock)).toHaveLength(2)
    expect(md).toContain("for 2 finding(s): CVE-2026-9001, CVE-2026-9002")
  })

  it("lists the no-fix findings with the facts about their packages", () => {
    const a = [alert({ fixedVersion: null, fixStatus: "will_not_fix", packageName: "libtiff6", sourcePackage: "tiff" })]
    const d = doc(a, [pkg({ name: "libtiff6", sourcePackage: "tiff", direct: true, inUse: false })])
    expect(d.items[0]).toMatchObject({ kind: "no_fix", title: "No fix available: Will not fix", notDependedOn: ["libtiff6"], notInUse: ["libtiff6"] })
  })
})

describe("renderPlanMarkdown", () => {
  it("escapes text from the data so it cannot become markup", () => {
    expect(mdText("<script>alert(1)</script> | [x](javascript:y)")).toBe("\\<script\\>alert(1)\\</script\\> \\| \\[x\\](javascript:y)")
    expect(mdFence("a ``` b")).toBe("````\na ``` b\n````")
  })

  it("writes the commands, the checks and how to verify", () => {
    const md = renderPlanMarkdown(doc([alert({})], [pkg({})]))
    expect(md).toContain("# Remediation plan: web-01")
    expect(md).not.toContain("Beta")
    expect(md).toContain("3.0.15-1~deb12u1")
    expect(md).toContain("apt-get install --only-upgrade --simulate 'libssl3'")
    expect(md).toContain("dpkg --compare-versions")
    expect(md).toContain("Restart these services after the update: nginx.service.")
    expect(md).toContain("heretix-cli upload sbom.json --hostname 'web-01'")
    expect(md).not.toContain("—")
  })

  it("numbers only what a rebuild of an image does not fix", () => {
    const a = [alert({}), alert({ packageName: "lodash", packageVersion: "4.17.20", ecosystem: "npm", sourcePackage: null, fixedVersion: "4.17.21" })]
    const md = renderPlanMarkdown(doc(a, [pkg({}), pkg({ name: "lodash", version: "4.17.20", ecosystem: "npm", sourcePackage: null, direct: true })], { ...host, assetType: "docker_image" }))
    expect(md).toContain("## 1. Upgrade lodash")
    expect(md).not.toContain("## 2.")
  })

  it("tells an image to be rebuilt, once for all its OS packages, rather than updated in place", () => {
    const a = [alert({}), alert({ packageName: "libc6", sourcePackage: "glibc", packageVersion: "2.36-9+deb12u7", fixedVersion: "2.36-9+deb12u8" })]
    const md = renderPlanMarkdown(doc(a, [pkg({}), pkg({ name: "libc6", sourcePackage: "glibc", version: "2.36-9+deb12u7" })], { ...host, assetType: "docker_image" }))
    expect(md.match(/^## Rebuild the image$/gm)).toHaveLength(1)
    expect(md.split("docker build --pull --no-cache")).toHaveLength(2)
    // The source packages are rows of the rebuild, not steps of their own.
    expect(md).toContain("| openssl | libssl3 | 3.0.11-1~deb12u2 | **3.0.15-1~deb12u1** | 1 |")
    expect(md).toContain("| glibc | libc6 | 2.36-9+deb12u7 | **2.36-9+deb12u8** | 1 |")
    expect(md).not.toMatch(/^## \d+\. Update /m)
    expect(md).toContain("Every target is at or above the fixed version of its findings.")
    expect(md).toContain("heretix cannot tell whether the newest base already has these fixes")
    expect(md).not.toContain("RUN ")
    expect(md).not.toContain("apt-get install --only-upgrade --simulate")
  })
})

describe("the newest build of an image's base", () => {
  const image = { ...host, assetType: "docker_image" }
  const cleared = [alert({ externalId: "CVE-2026-1" }), alert({ externalId: "CVE-2026-2", isKev: true })]
  const ffmpeg = alert({ externalId: "CVE-2026-3", packageName: "ffmpeg", sourcePackage: "ffmpeg", packageVersion: "7:5.1", fixedVersion: "7:5.2" })
  const packages = [pkg({}), pkg({ name: "ffmpeg", sourcePackage: "ffmpeg", version: "7:5.1" })]
  const rebuild = { base: "node:22-slim", clears: (a: { externalId?: string }) => ["CVE-2026-1", "CVE-2026-2"].includes(a.externalId!) }
  const build = (alerts: PlanAlert[], r: typeof rebuild | null = rebuild) => buildPlanDocument({
    asset: image, newestBase: { built: "2026-11-25T10:00:00.000Z" }, plan: buildRemediationPlan(alerts, packages.map((p) => ({ ...p, deps: [] })), r),
    alerts, packages, workarounds: new Map(), generatedAt: now,
  })

  it("puts what it clears in one step, and the rest where it was", () => {
    const d = build([...cleared, ffmpeg])
    expect(d.checks).toMatchObject([{ level: "ok" }])
    expect(d.items.map((i) => [i.kind, i.alerts.length])).toEqual([["image_rebuild", 2], ["os_update", 1]])
    expect(d.items[0]).toMatchObject({ title: "Rebuild the image on the newest node:22-slim", base: "node:22-slim", built: "2026-11-25T10:00:00.000Z", checkedAt: image.inventoryAt })
    expect(build([...cleared, ffmpeg], null).items.map((i) => i.kind)).toEqual(["os_update", "os_update"])
  })

  it("says in the procedure how many it clears, and what may be left", () => {
    const md = renderPlanMarkdown(build([...cleared, ffmpeg]))
    expect(md.match(/^## Rebuild the image$/gm)).toHaveLength(1)
    expect(md).toContain("on the newest **node:22-slim** (built 2026-11-25) clears about 2 of the 3 finding(s). Checked 2026-11-20. Based on the base image only. Packages your Dockerfile pins or updates may differ.")
    expect(md).toContain("findings that the newest base does not clear")
    expect(md).toContain("| ffmpeg | ffmpeg |")
    expect(md).not.toContain("| openssl | libssl3 |")
    expect(md).not.toContain("heretix cannot tell whether")
    expect(md.match(/docker build --pull --no-cache/g)).toHaveLength(1)
  })

  it("needs no table when the rebuild clears every OS package", () => {
    const md = renderPlanMarkdown(build(cleared))
    expect(md).toContain("clears about 2 of the 2 finding(s)")
    expect(md).toContain("docker build --pull --no-cache")
    expect(md).not.toContain("| Source package |")
  })

  it("leaves the dates out when neither is known", () => {
    const md = renderPlanMarkdown(buildPlanDocument({
      asset: { ...image, inventoryAt: null }, plan: buildRemediationPlan(cleared, packages.map((p) => ({ ...p, deps: [] })), rebuild),
      alerts: cleared, packages, workarounds: new Map(), generatedAt: now,
    }))
    expect(md).toContain("on the newest **node:22-slim** clears about 2 of the 2 finding(s). Based on the base image only.")
  })

  it("gives heretix-cli remediate nothing to apply: an image is not updated in place", () => {
    const data = planData(build([...cleared, ffmpeg]), "a1")
    expect(data.steps).toEqual([])
    expect(data.notApplied).toMatchObject({ osUpdatesWithoutPackages: 2, products: 0, noFix: 0, dependencies: 0 })
  })

  it("escapes a base image name that holds markup", () => {
    const md = renderPlanMarkdown(build(cleared, { ...rebuild, base: "x](http://evil.example) <img src=x>" }))
    expect(md).not.toMatch(/(?<!\\)<img/)
    expect(md).not.toMatch(/(?<!\\)\]\(http/)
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

describe("buildPlanDocument: Java libraries of one release", () => {
  it("is one step whose targets cover every finding, with the major version change named", () => {
    const java = (packageName: string, fixedVersion: string) =>
      ({ alert: alert({ ecosystem: "Maven", sourcePackage: null, packageName, packageVersion: "5.3.6", fixedVersion }), pkg: pkg({ ecosystem: "Maven", source: "jar", sourcePackage: null, name: packageName, version: "5.3.6", direct: null }) })
    const all = [java("org.springframework:spring-web", "6.0.0"), java("org.springframework:spring-webmvc", "5.3.42")]
    const d = doc(all.map((j) => j.alert), all.map((j) => j.pkg))
    expect(d.items.map((i) => i.title)).toEqual(["Update org.springframework 5.3.6 (2 packages)"])
    expect(d.items[0].checks.map((c) => c.level)).toEqual(["ok", "warning"])
    const md = renderPlanMarkdown(d)
    expect(md).toContain("org.springframework: 5.3.6 to **5.3.42** or later")
    expect(md).toContain("org.springframework:spring-web: 5.3.6 to **6.0.0** or later")
  })

  it("names every library, even one whose findings are past the rows of the table", () => {
    const spring = (packageName: string, cvssScore: number) => alert({ ecosystem: "Maven", sourcePackage: null, packageName, packageVersion: "5.3.6", fixedVersion: "5.3.42", cvssScore, severity: null })
    const all = [...Array.from({ length: 120 }, () => spring("org.springframework:spring-web", 9)), spring("org.springframework:spring-core", 2)]
    const md = renderPlanMarkdown(doc(all, []))
    expect(md).not.toContain("| org.springframework:spring-core")
    expect(md).toContain("Packages of this release with findings, updated together: org.springframework:spring-core, org.springframework:spring-web.")
    // One library is named by its title already.
    expect(renderPlanMarkdown(doc([all[0]], []))).not.toContain("updated together")
  })
})

describe("renderPlanScript", () => {
  it("checks by default, stops on another host, and never restarts or reboots", () => {
    const sh = renderPlanScript(doc([alert({})], [pkg({})]))
    expect(sh.startsWith("#!/bin/sh\n")).toBe(true)
    expect(sh).not.toContain("Beta")
    expect(sh).toContain('MODE="${MODE:-check}"')
    expect(sh).toContain("PLAN_HOST='web-01'")
    // A step updates only what is still installed, so a package removed since the scan does not stop it.
    expect(sh).toContain("p=$(installed 'libssl3')")
    expect(sh).toContain("apt-get install --only-upgrade -y $p")
    expect(sh).not.toMatch(/systemctl restart|reboot\s*$|shutdown/m)
    expect(sh).toContain("Restart: nginx.service")
  })

  it("refreshes the package lists once, not in every step", () => {
    const sh = renderPlanScript(doc(
      [alert({}), alert({ externalId: "CVE-2026-2", packageName: "zlib1g", sourcePackage: "zlib", fixedVersion: "1:1.3-1" })],
      [pkg({}), pkg({ name: "zlib1g", sourcePackage: "zlib", version: "1:1.2-1", sourceVersion: "1:1.2-1" })],
    ))
    expect(sh.match(/^\s*apt-get update\b/gm)).toHaveLength(1)
    expect(sh.match(/^p=\$\(installed /gm)).toHaveLength(2)
  })

  it("names the services to restart apart from the processes no service restart reaches", () => {
    const sh = renderPlanScript(doc([alert({})], [pkg({ usedBy: ["nginx.service", "bash", "sudo", "user@1000.service"] })]))
    expect(sh).toContain("Restart: nginx.service user@1000.service'")
    expect(sh).toMatch(/Also loaded by processes outside a service .*: bash sudo'/)
    const md = renderPlanMarkdown(doc([alert({})], [pkg({ usedBy: ["nginx.service", "bash"] })]))
    expect(md).toContain("Restart these services after the update: nginx.service. Also loaded by processes outside a service")
  })

  it("says a kernel was updated only when the kernel step updated one", () => {
    const sh = renderPlanScript(doc([alert({})], [pkg({})]))
    expect(sh).toContain('if [ "$kernel" = 1 ]; then echo "A kernel package was updated')
    expect(sh).not.toMatch(/; then kernel=1;/)
  })

  it("goes on after a step that fails, and ends with 1", () => {
    // Runs the script with stand-ins for the package manager: the first step's update fails.
    const el9 = { ecosystem: "AlmaLinux:9" }
    const d = doc(
      [
        alert({ ...el9, packageName: "nss", sourcePackage: "nss", packageVersion: "1-1.el9", fixedVersion: "0:1-2.el9" }),
        alert({ ...el9, externalId: "CVE-2026-2", packageName: "tar", sourcePackage: "tar", packageVersion: "1-1.el9", fixedVersion: "0:1-2.el9" }),
      ],
      [pkg({ ...el9, name: "nss", sourcePackage: "nss", version: "1-1.el9" }), pkg({ ...el9, name: "tar", sourcePackage: "tar", version: "1-1.el9" })],
    )
    const bin = mkdtempSync(join(tmpdir(), "plan-script-"))
    const command = (name: string, body: string) => writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
    command("id", "echo 0")
    command("hostname", "echo web-01")
    command("rpm", `case "$1" in --eval) echo 0 ;; *) [ "$2" = --quiet ] || echo 0:1-2.el9 ;; esac`)
    const run = (mode: string) =>
      spawnSync("sh", ["-c", renderPlanScript(d)], { encoding: "utf8", env: { NODE_ENV: "test", PATH: `${bin}:/usr/bin:/bin`, MODE: mode } })
    try {
      command("dnf", `echo "dnf $*"; case "$*" in *nss*) exit 1 ;; *check-update*) exit 100 ;; esac`)
      for (const [mode, did] of [["apply", "dnf upgrade -y tar"], ["check", "dnf check-update tar"]]) {
        const failed = run(mode)
        expect(failed.stderr, mode).toMatch(/^FAILED: \d\. .*nss/m)
        expect(failed.stderr, mode).not.toMatch(/^FAILED: .*tar/m)
        expect(failed.stdout, mode).toContain(did)
        expect(failed.status, mode).toBe(1)
      }
      command("dnf", `case "$*" in *check-update*) exit 100 ;; esac`)
      for (const mode of ["apply", "check"]) {
        const ok = run(mode)
        expect(ok.stderr, mode).toBe("")
        expect(ok.status, mode).toBe(0)
      }
    } finally {
      rmSync(bin, { recursive: true })
    }
  })

  it("keeps line breaks in data out of the script", () => {
    const sh = renderPlanScript(doc([alert({ packageName: "libssl3" })], [pkg({})], { ...host, hostname: "web-01\nrm -rf /" }))
    expect(sh).not.toMatch(/^rm -rf/m)
  })
})

describe("the check after an rpm or apk update", () => {
  const el9 = { ecosystem: "AlmaLinux:9", sourcePackage: "nss" }
  const nss = [
    alert({ ...el9, packageName: "nss", packageVersion: "3.124.0-5.el9_6", fixedVersion: "0:3.124.0-8.el9_8" }),
    alert({ ...el9, packageName: "nss", packageVersion: "3.124.0-5.el9_6", fixedVersion: "3.124.0-10.el9_8" }),
    alert({ ...el9, packageName: "nspr", packageVersion: "4.39.0-5.el9_6", fixedVersion: "0:4.39.0-8.el9_8" }),
  ]
  const nssPackages = [
    pkg({ ...el9, name: "nss", version: "3.124.0-5.el9_6" }),
    pkg({ ...el9, name: "nspr", version: "4.39.0-5.el9_6" }),
    pkg({ ...el9, name: "nss-util", version: "3.124.0-5.el9_6" }),
  ]

  it("holds each package to the highest fix of its own findings, not to one for the source", () => {
    const d = doc(nss, nssPackages)
    const item = d.items[0] as OsUpdateItem
    expect(item.packageFixes).toEqual([
      { name: "nspr", version: "0:4.39.0-8.el9_8" },
      { name: "nss", version: "3.124.0-10.el9_8" },
    ])
    // The epoch rpm reports for a package without one.
    const loop = "for t in 'nspr=0:4.39.0-8.el9_8' 'nss=0:3.124.0-10.el9_8'; do"
    expect(renderPlanScript(d)).toContain(loop)
    expect(renderPlanMarkdown(d)).toContain(loop)
  })

  it("says which packages have a fixed version it cannot compare", () => {
    const d = doc([...nss, alert({ ...el9, packageName: "nss-util", packageVersion: "3.124.0-5.el9_6", fixedVersion: "3.125" })], nssPackages)
    expect((d.items[0] as OsUpdateItem).packageFixes.map((f) => f.name)).toEqual(["nspr", "nss"])
    expect(renderPlanScript(d)).toContain("echo 'not checked, the next scan tells: nss-util'")
  })

  it("compares an Alpine package with apk", () => {
    const alpine = { ecosystem: "Alpine:v3.21", sourcePackage: "busybox", packageName: "busybox", packageVersion: "1.37.0-r14" }
    const d = doc([alert({ ...alpine, fixedVersion: "1.37.0-r9" }), alert({ ...alpine, fixedVersion: "1.37.0-r15" })],
      [pkg({ ecosystem: "Alpine:v3.21", name: "busybox", sourcePackage: "busybox", version: "1.37.0-r14" })])
    expect((d.items[0] as OsUpdateItem).packageFixes).toEqual([{ name: "busybox", version: "1.37.0-r15" }])
    expect(renderPlanScript(d)).toContain('apk version -t "$v" "$fix"')
  })

  it("does not judge a kernel, whose fix runs only after the reboot", () => {
    const kernel = { ecosystem: "AlmaLinux:9", sourcePackage: "kernel" }
    const d = doc([alert({ ...kernel, packageName: "kernel-core", packageVersion: "5.14.0-1.el9", fixedVersion: "5.14.0-2.el9" })],
      [pkg({ ...kernel, name: "kernel-core", version: "5.14.0-1.el9" })])
    expect((d.items[0] as OsUpdateItem).packageFixes).toEqual([])
    expect(renderPlanScript(d)).not.toContain("NOT FIXED: ")
    expect(renderPlanScript(d)).toContain("uname -r")
  })
})

describe("isSafeToken", () => {
  it("takes package names and versions of dpkg, rpm and apk, and nothing a shell reads", () => {
    for (const ok of ["a", "libssl3", "openssl-libs", "1:3.0.7-24.el9", "3.0.11-1~deb12u2", "g++", "libstdc++6", "python3.11"]) expect(isSafeToken(ok), ok).toBe(true)
    for (const bad of ["a b", "a;b", "$(x)", "`x`", "a'b", "-rf", "gzip-", "-", "a\nb", ""]) expect(isSafeToken(bad), bad).toBe(false)
  })
})

describe("renderPlanMarkdown: when the packages were collected", () => {
  const line = (asset: PlanAsset) => renderPlanMarkdown(doc([alert({})], [pkg({})], asset)).split("\n").find((l) => l.startsWith("- Inventory:"))

  it("is the inventory's time and not the last scan's, and unknown when it is", () => {
    expect(line(host)).toContain("- Inventory: 2026-11-20T00:00:00.000Z, heretix-cli")
    expect(line({ ...host, inventoryAt: null })).toContain("- Inventory: unknown, heretix-cli")
    expect(line({ ...host, inventoryAt: null, sbomTool: null })).toBe("- Inventory: unknown")
  })
})

describe("buildPlanDocument: Microsoft products", () => {
  const winHost: PlanAsset = { ...host, name: "win-01", hostname: "win-01", osName: "Windows Server 2022 Standard (10.0.20348.5761)" }
  const win = { packageName: "Windows Server 2022", packageVersion: "10.0.20348.5761", ecosystem: "advisory", sourcePackage: null, fixedVersion: "10.0.20348.6019" }
  const winPkg = (source: string) => pkg({ name: win.packageName, version: win.packageVersion, ecosystem: "advisory", source, sourcePackage: null, inUse: null, usedBy: [] })
  const update = (kbs: string[], failed = false) => ({ product: win.packageName, version: win.fixedVersion, kbs, failed })

  it("names the KB, the restart, and collecting again for a version the SBOM reports", () => {
    const md = renderPlanMarkdown(doc([alert(win)], [winPkg("sbom")], winHost, { microsoftUpdates: [update(["5143584"])] }))
    expect(md).toContain("1. Install [KB5143584](https://www.catalog.update.microsoft.com/Search.aspx?q=KB5143584), or any later cumulative update,")
    expect(md).toContain("2. Restart the server")
    expect(md).toContain("3. After the update, collect the asset again")
    expect(md).not.toContain("edit the package's version")
    expect(md).toContain("heretix-cli.exe collect --output sbom.json")
    expect(md).not.toContain("sudo")
  })

  it("falls back to the target build, and says so, when the KB could not be read", () => {
    const d = doc([alert(win)], [winPkg("sbom")], winHost, { microsoftUpdates: [update([], true)] })
    expect(d.items[0].checks.some((c) => c.level === "attention" && c.text.includes("KB number could not be read"))).toBe(true)
    expect(renderPlanMarkdown(d)).toContain("the update that brings build 10.0.20348.6019")
  })

  it("has the version edited by hand only for a product registered by hand", () => {
    expect(renderPlanMarkdown(doc([alert(win)], [winPkg("manual")], winHost))).toContain("edit the package's version")
    const node = { packageName: "Node.js", packageVersion: "18.19.0", ecosystem: "product", sourcePackage: null, fixedVersion: "18.20.4" }
    const md = renderPlanMarkdown(doc([alert(node)], [pkg({ name: "Node.js", version: "18.19.0", ecosystem: "product", source: "sbom", sourcePackage: null })]))
    expect(md).not.toContain("edit the package's version")
    expect(md).toContain("collect the asset again and scan it")
  })

  it("does not call an update of another Microsoft product a restart of the server", () => {
    const sql = { packageName: "Microsoft SQL Server 2022", packageVersion: "16.0.4100.1", ecosystem: "advisory", sourcePackage: null, fixedVersion: "16.0.4200.1" }
    const md = renderPlanMarkdown(doc([alert(sql)], [pkg({ name: sql.packageName, version: sql.packageVersion, ecosystem: "advisory", source: "sbom", sourcePackage: null })], winHost,
      { microsoftUpdates: [{ product: sql.packageName, version: sql.fixedVersion, kbs: ["5000001", "5000002"], failed: false }] }))
    expect(md).toContain("q=KB5000001) or [KB5000002]")
    expect(md).toContain("or a later update of the same line")
    expect(md).not.toContain("Restart the server")
  })
})

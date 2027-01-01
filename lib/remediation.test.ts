import { describe, it, expect } from "vitest"
import { buildRemediationPlan, compareAlertUrgency, isOsEcosystem, sourcePackageToShow, splitReleaseTargets, targetFor, type RemediationAlertInput, type RemediationPackageInput } from "./remediation"

let seq = 0
function alert(overrides: Partial<RemediationAlertInput>): RemediationAlertInput {
  return {
    id: `a${++seq}`,
    packageName: "pkg",
    packageVersion: "1.0.0",
    ecosystem: "npm",
    sourcePackage: null,
    fixedVersion: "1.0.1",
    fixStatus: null,
    distroPriority: null,
    severity: "MEDIUM",
    cvssScore: 5,
    isKev: false,
    ...overrides,
  }
}

function pkg(name: string, version: string, direct: boolean | null, deps: string[] = [], ecosystem = "npm", source = "sbom"): RemediationPackageInput {
  return { name, version, ecosystem, direct, deps, source }
}

describe("isOsEcosystem", () => {
  it("tells OS ecosystems from language ones", () => {
    for (const e of ["Debian:12", "Ubuntu:22.04:LTS", "Red Hat:9", "Rocky Linux:9", "Alpine:v3.20", "Oracle Linux:9", "oracle-linux", ""]) {
      expect(isOsEcosystem(e)).toBe(true)
    }
    for (const e of ["npm", "PyPI", "Go", "Maven", "Packagist"]) {
      expect(isOsEcosystem(e)).toBe(false)
    }
  })
})

describe("sourcePackageToShow", () => {
  it("shows the recorded source of a distro package (libssl3 from openssl)", () => {
    expect(sourcePackageToShow({ name: "libssl3", ecosystem: "Ubuntu:22.04:LTS", sourcePackage: "openssl" })).toBe("openssl")
  })

  it("shows a distro package with no recorded source as its own source", () => {
    expect(sourcePackageToShow({ name: "bash", ecosystem: "Debian:12", sourcePackage: null })).toBe("bash")
    expect(sourcePackageToShow({ name: "bash", ecosystem: "Red Hat:9" })).toBe("bash")
  })

  it("shows nothing for a language package or a product with no ecosystem", () => {
    expect(sourcePackageToShow({ name: "lodash", ecosystem: "npm", sourcePackage: null })).toBeNull()
    expect(sourcePackageToShow({ name: "FortiOS", ecosystem: "", sourcePackage: null })).toBeNull()
  })
})

describe("buildRemediationPlan", () => {
  it("groups fixable OS findings by source package, with their fixed versions", () => {
    const plan = buildRemediationPlan([
      alert({ packageName: "openssh", ecosystem: "Red Hat:9", sourcePackage: "openssh", fixedVersion: "8.7p1-45.el9" }),
      alert({ packageName: "openssh-clients", ecosystem: "Red Hat:9", sourcePackage: "openssh", fixedVersion: "8.7p1-45.el9" }),
      alert({ packageName: "curl", ecosystem: "Red Hat:9", sourcePackage: null, fixedVersion: "7.76.1-31.el9" }),
    ], [])
    expect(plan.actions.map((a) => [a.kind, a.target, a.alertIds.length])).toEqual([
      ["os_update", "openssh", 2],
      ["os_update", "curl", 1],
    ])
    expect(plan.actions[0]).toMatchObject({ upgradeTo: [{ package: "openssh", from: "1.0.0", version: "8.7p1-45.el9" }], packages: ["openssh", "openssh-clients"] })
  })

  it("sends a vulnerable direct dependency to direct_upgrade and a transitive one to the direct dependencies above it", () => {
    const packages = [
      pkg("axios", "1.7.0", true),
      pkg("fastify", "4.0.0", true, ["pkg:npm/light-my-request@5.0.0"]),
      pkg("prisma", "6.0.0", true, ["pkg:npm/light-my-request@5.0.0"]),
      // Reached through an indirect hop: the walk continues past it to fastify.
      pkg("light-my-request", "5.0.0", false, ["pkg:npm/cookie@0.5.0"]),
      pkg("cookie", "0.5.0", false),
    ]
    const plan = buildRemediationPlan([
      alert({ packageName: "axios", packageVersion: "1.7.0", fixedVersion: "1.12.0" }),
      alert({ packageName: "axios", packageVersion: "1.7.0", fixedVersion: "1.8.2" }),
      alert({ packageName: "cookie", packageVersion: "0.5.0", fixedVersion: "0.7.0" }),
    ], packages)
    const byKind = Object.fromEntries(plan.actions.map((a) => [a.kind, a]))
    expect(byKind.direct_upgrade).toMatchObject({ target: "axios", upgradeTo: [{ package: "axios", from: "1.7.0", version: "1.12.0" }] })
    expect(byKind.via_direct).toMatchObject({ target: "fastify / prisma", roots: ["fastify", "prisma"], packages: ["cookie"], upgradeTo: [{ package: "cookie", from: "0.5.0", version: "0.7.0" }] })
  })

  it("targets the highest fixed version of a group, compared the way its ecosystem orders versions", () => {
    const plan = buildRemediationPlan([
      alert({ packageName: "openssl", ecosystem: "Ubuntu:22.04:LTS", sourcePackage: "openssl", fixedVersion: "3.0.2-0ubuntu1.9" }),
      alert({ packageName: "libssl3", ecosystem: "Ubuntu:22.04:LTS", sourcePackage: "openssl", fixedVersion: "3.0.2-0ubuntu1.15" }),
      alert({ packageName: "openssl", ecosystem: "Ubuntu:22.04:LTS", sourcePackage: "openssl", fixedVersion: "3.0.2-0ubuntu1.10" }),
      alert({ packageName: "kernel", ecosystem: "Rocky Linux:9", sourcePackage: "kernel", fixedVersion: "5.14.0-362.8.1.el9_3" }),
      alert({ packageName: "kernel", ecosystem: "Rocky Linux:9", sourcePackage: "kernel", fixedVersion: "5.14.0-362.13.1.el9_3" }),
    ], [])
    const byTarget = Object.fromEntries(plan.actions.map((a) => [a.target, a.upgradeTo.map((t) => t.version)]))
    // A text sort would pick ...1.9 over ...1.15, and ...362.8 over ...362.13.
    expect(new Set(byTarget.openssl)).toEqual(new Set(["3.0.2-0ubuntu1.15"]))
    expect(new Set(byTarget.kernel)).toEqual(new Set(["5.14.0-362.13.1.el9_3"]))
  })

  it("gives each installed version its own target, so two release lines are not merged into one jump", () => {
    const plan = buildRemediationPlan([
      alert({ packageName: "brace-expansion", packageVersion: "2.0.2", fixedVersion: "2.0.3" }),
      alert({ packageName: "brace-expansion", packageVersion: "2.0.2", fixedVersion: "2.1.7" }),
      alert({ packageName: "brace-expansion", packageVersion: "5.0.9", fixedVersion: "5.0.10" }),
      alert({ packageName: "brace-expansion", packageVersion: "5.0.9", fixedVersion: "5.0.12" }),
    ], [pkg("brace-expansion", "2.0.2", true), pkg("brace-expansion", "5.0.9", true)])
    expect(plan.actions).toHaveLength(1)
    expect(plan.actions[0].upgradeTo).toEqual([
      { package: "brace-expansion", from: "2.0.2", version: "2.1.7" },
      { package: "brace-expansion", from: "5.0.9", version: "5.0.12" },
    ])
  })

  it("keeps a single target for one installed version even when its fixes span release lines", () => {
    // 1.24.6 is fixed by 1.24.13 for some findings but only by 1.26.9 for another: 1.26.9 fixes all.
    const plan = buildRemediationPlan([
      alert({ packageName: "stdlib", packageVersion: "go1.24.6", ecosystem: "Go", fixedVersion: "1.24.13" }),
      alert({ packageName: "stdlib", packageVersion: "go1.24.6", ecosystem: "Go", fixedVersion: "1.26.9" }),
      alert({ packageName: "stdlib", packageVersion: "go1.24.6", ecosystem: "Go", fixedVersion: "1.25.8" }),
    ], [pkg("stdlib", "go1.24.6", null, [], "Go")])
    expect(plan.actions[0].upgradeTo).toEqual([{ package: "stdlib", from: "go1.24.6", version: "1.26.9" }])
  })

  it("gives each vulnerable package its own target when findings arrive through a direct dependency", () => {
    const packages = [
      pkg("fastify", "4.0.0", true, ["pkg:npm/cookie@0.5.0", "pkg:npm/minimist@1.2.0"]),
      pkg("cookie", "0.5.0", false),
      pkg("minimist", "1.2.0", false),
    ]
    const plan = buildRemediationPlan([
      alert({ packageName: "cookie", packageVersion: "0.5.0", fixedVersion: "0.6.0" }),
      alert({ packageName: "cookie", packageVersion: "0.5.0", fixedVersion: "0.7.0" }),
      alert({ packageName: "minimist", packageVersion: "1.2.0", fixedVersion: "1.2.6" }),
    ], packages)
    expect(plan.actions).toHaveLength(1)
    // One merged version would compare 0.7.0 with 1.2.6, which belong to different packages.
    expect(plan.actions[0].upgradeTo).toEqual([
      { package: "cookie", from: "0.5.0", version: "0.7.0" },
      { package: "minimist", from: "1.2.0", version: "1.2.6" },
    ])
  })

  it("puts Go's stdlib under go_rebuild and a package with no known parent under package_update", () => {
    const plan = buildRemediationPlan([
      alert({ packageName: "stdlib", packageVersion: "go1.22.1", ecosystem: "Go", fixedVersion: "1.22.5" }),
      alert({ packageName: "pip", packageVersion: "23.0", ecosystem: "PyPI", fixedVersion: "23.3" }),
    ], [pkg("stdlib", "go1.22.1", null, [], "Go"), pkg("pip", "23.0", null, [], "PyPI")])
    expect(plan.actions.map((a) => [a.kind, a.target]).sort()).toEqual([["go_rebuild", "stdlib"], ["package_update", "pip"]])
  })

  describe("Java libraries of one release", () => {
    const java = (packageName: string, packageVersion: string, fixedVersion: string | null, more: Partial<RemediationAlertInput> = {}) =>
      alert({ ecosystem: "Maven", packageName, packageVersion, fixedVersion, ...more })
    const shown = (alerts: RemediationAlertInput[], packages: RemediationPackageInput[] = []) =>
      buildRemediationPlan(alerts, packages).actions.map((a) => [a.target, ...a.upgradeTo.map((u) => `${u.package} ${u.from} > ${u.version}`)])

    it("are one change, to the highest version any of them needs", () => {
      const alerts = [
        java("org.apache.tomcat:tomcat-catalina", "10.1.16", "10.1.58"),
        java("org.apache.tomcat:tomcat-catalina", "10.1.16", "10.1.9"),
        java("org.apache.tomcat:tomcat-coyote", "10.1.16", "10.1.55", { isKev: true }),
        java("org.apache.tomcat:tomcat-coyote", "10.1.16", null),
      ]
      const plan = buildRemediationPlan(alerts, [])
      expect(shown(alerts)).toEqual([["org.apache.tomcat 10.1.16 (2 packages)", "org.apache.tomcat 10.1.16 > 10.1.58"]])
      expect(plan.actions[0]).toMatchObject({ kind: "package_update", kev: 1, packages: ["org.apache.tomcat:tomcat-catalina", "org.apache.tomcat:tomcat-coyote"] })
      expect(plan.actions[0].alertIds).toEqual(alerts.slice(0, 3).map((a) => a.id))
      expect(plan.noFix[0].alertIds).toEqual([alerts[3].id])
    })

    it("name the library whose fix is in another major version, so the rest does not seem to need it", () => {
      const spring = [
        java("org.springframework:spring-web", "5.3.6", "6.0.0"),
        java("org.springframework:spring-web", "5.3.6", "5.3.38"),
        java("org.springframework:spring-webmvc", "5.3.6", "5.3.42"),
        java("org.springframework:spring-core", "5.3.6", "5.3.14"),
      ]
      const plan = buildRemediationPlan(spring, [])
      expect(plan.actions).toHaveLength(1)
      expect(plan.actions[0].upgradeTo).toEqual([
        { package: "org.springframework", from: "5.3.6", version: "5.3.42" },
        { package: "org.springframework:spring-web", from: "5.3.6", version: "6.0.0" },
      ])
      expect(targetFor(plan.actions[0], spring[0])?.version).toBe("6.0.0")
      expect(targetFor(plan.actions[0], spring[2])?.version).toBe("5.3.42")
      // No fix in the installed major version: the next one up is the target.
      expect(shown([java("io.netty:a", "1.0", "2.5"), java("io.netty:b", "1.0", "3.1"), java("io.netty:c", "1.0", "2.7")]))
        .toEqual([["io.netty 1.0 (3 packages)", "io.netty 1.0 > 2.7", "io.netty:b 1.0 > 3.1"]])
    })

    it("are not grouped for a project not known to release its libraries together, which would give a version one of them never had", () => {
      // There is no commons-text 1.26.0, and bootstrap 3.5.0 was never released.
      expect(shown([
        java("org.apache.commons:commons-text", "1.9", "1.10.0"), java("org.apache.commons:commons-compress", "1.9", "1.26.0"),
        java("org.webjars:jquery", "3.4.1", "3.5.0"), java("org.webjars:bootstrap", "3.4.1", "3.4.2"),
      ]).sort()).toEqual([
        ["org.apache.commons:commons-compress", "org.apache.commons:commons-compress 1.9 > 1.26.0"],
        ["org.apache.commons:commons-text", "org.apache.commons:commons-text 1.9 > 1.10.0"],
        ["org.webjars:bootstrap", "org.webjars:bootstrap 3.4.1 > 3.4.2"],
        ["org.webjars:jquery", "org.webjars:jquery 3.4.1 > 3.5.0"],
      ])
      // A groupId that only starts like a listed one is another project.
      expect(shown([java("io.netty.evil:a", "1", "2"), java("io.netty.evil:b", "1", "2")])).toHaveLength(2)
    })

    it("have their targets taken apart only for a release on several major versions", () => {
      const t = (pkg: string, from: string, version: string) => ({ package: pkg, from, version })
      expect(splitReleaseTargets([t("org.springframework", "5.3.6", "5.3.42"), t("org.springframework:spring-web", "5.3.6", "6.0.0")]))
        .toEqual({ version: "5.3.42", others: [{ name: "spring-web", version: "6.0.0" }] })
      expect(splitReleaseTargets([])).toBeNull()
      expect(splitReleaseTargets([t("org.springframework", "5.3.6", "5.3.42")])).toBeNull()
      // Two installed versions of one package, and the packages under a direct dependency.
      expect(splitReleaseTargets([t("g:a", "1.0", "1.1"), t("g:a", "2.0", "2.1")])).toBeNull()
      expect(splitReleaseTargets([t("lodash", "4.0", "4.1"), t("minimist", "1.0", "1.2")])).toBeNull()
    })

    it("are apart when the version, the groupId or the ecosystem differs, and one alone keeps its name", () => {
      const rows = shown([
        java("io.netty:netty-codec", "4.1.1", "4.1.9"), java("io.netty:netty-common", "4.1.1", "4.1.8"),
        java("io.netty:netty-codec", "4.1.2", "4.1.9"), java("io.netty:netty-common", "4.1.2", "4.1.8"),
        java("io.netty:netty-handler", "4.1.3", "4.1.9"),
        java("io.netty.incubator:codec", "4.1.1", "4.1.9"),
        java("com.h2database:h2", "1.4.200", "2.0.206"), java("com.h2database:h2", "2.1.1", "2.1.210"),
        alert({ ecosystem: "npm", packageName: "a:b", fixedVersion: "2" }), alert({ ecosystem: "npm", packageName: "a:c", fixedVersion: "2" }),
      ]).map((r) => r[0]).sort()
      expect(rows).toEqual([
        "a:b", "a:c", "com.h2database:h2", "io.netty 4.1.1 (2 packages)", "io.netty 4.1.2 (2 packages)",
        "io.netty.incubator:codec", "io.netty:netty-handler",
      ])
    })

    it("stay under the dependency that is known to bring them in", () => {
      const packages = [
        pkg("org.springframework:spring-web", "5.3.6", true, [], "Maven"), pkg("org.springframework:spring-core", "5.3.6", true, [], "Maven"),
      ]
      expect(shown([java("org.springframework:spring-web", "5.3.6", "5.3.38"), java("org.springframework:spring-core", "5.3.6", "5.3.14")], packages).map((r) => r[0]))
        .toEqual(["org.springframework:spring-web", "org.springframework:spring-core"])
    })
  })

  it("puts a product registered by hand under product_update, whatever ecosystem its findings carry", () => {
    const plan = buildRemediationPlan([
      alert({ packageName: "FortiOS", packageVersion: "7.2.4", ecosystem: "", fixedVersion: "7.2.5" }),
      alert({ packageName: "FortiOS", packageVersion: "7.2.4", ecosystem: "advisory", fixedVersion: "7.2.8" }),
    ], [pkg("FortiOS", "7.2.4", null, [], "advisory", "manual")])
    expect(plan.actions).toHaveLength(1)
    expect(plan.actions[0]).toMatchObject({ kind: "product_update", target: "FortiOS", upgradeTo: [{ package: "FortiOS", from: "7.2.4", version: "7.2.8" }] })
  })

  it("puts the Windows Server release a scanner reported under product_update, upgrading to the highest fix build", () => {
    // Imported from heretix-cli's SBOM: source "sbom", ecosystem "advisory".
    const plan = buildRemediationPlan([
      alert({ packageName: "Windows Server 2022", packageVersion: "10.0.20348.999", ecosystem: "advisory", fixedVersion: "10.0.20348.5761" }),
      alert({ packageName: "Windows Server 2022", packageVersion: "10.0.20348.999", ecosystem: "advisory", fixedVersion: "10.0.20348.1006" }),
    ], [pkg("Windows Server 2022", "10.0.20348.999", null, [], "advisory")])
    expect(plan.actions).toHaveLength(1)
    expect(plan.actions[0]).toMatchObject({
      kind: "product_update",
      target: "Windows Server 2022",
      upgradeTo: [{ package: "Windows Server 2022", from: "10.0.20348.999", version: "10.0.20348.5761" }],
    })
  })

  it("puts a runtime a scanner found outside any package manager (ecosystem product) under product_update", () => {
    // Node.js built from source under /usr/local, as heretix-cli reports it.
    const plan = buildRemediationPlan([
      alert({ packageName: "Node.js", packageVersion: "20.11.1", ecosystem: "product", fixedVersion: "20.11.2" }),
    ], [pkg("Node.js", "20.11.1", null, [], "product")])
    expect(plan.actions).toHaveLength(1)
    expect(plan.actions[0]).toMatchObject({ kind: "product_update", target: "Node.js" })
  })

  it("bundles findings with no fixed version by fix status, counting the distro ratings, and never makes them an action", () => {
    const plan = buildRemediationPlan([
      alert({ ecosystem: "Debian:12", fixedVersion: null, fixStatus: null, distroPriority: "unimportant" }),
      alert({ ecosystem: "Debian:12", fixedVersion: null, fixStatus: null, distroPriority: "unimportant" }),
      alert({ ecosystem: "Red Hat:9", fixedVersion: null, fixStatus: "deferred", distroPriority: "low" }),
      alert({ ecosystem: "Red Hat:9", fixedVersion: null, fixStatus: "will_not_fix", distroPriority: null }),
      alert({ ecosystem: "npm", fixedVersion: null }),
    ], [])
    expect(plan.actions).toEqual([])
    const byStatus = Object.fromEntries(plan.noFix.map((g) => [g.key, g]))
    expect(byStatus[""]).toMatchObject({ fixStatus: null, distroPriorities: { unimportant: 2, "": 1 } })
    expect(byStatus.deferred.distroPriorities).toEqual({ low: 1 })
    expect(byStatus.will_not_fix.alertIds).toHaveLength(1)
  })

  it("orders groups KEV first, then by worst severity, then by size", () => {
    const plan = buildRemediationPlan([
      alert({ packageName: "big", ecosystem: "Debian:12", sourcePackage: "big", severity: "HIGH" }),
      alert({ packageName: "big", ecosystem: "Debian:12", sourcePackage: "big", severity: "HIGH" }),
      alert({ packageName: "crit", ecosystem: "Debian:12", sourcePackage: "crit", severity: "CRITICAL" }),
      alert({ packageName: "kev", ecosystem: "Debian:12", sourcePackage: "kev", severity: "LOW", isKev: true }),
    ], [])
    expect(plan.actions.map((a) => a.target)).toEqual(["kev", "crit", "big"])
    expect(plan.actions[1]).toMatchObject({ worst: "critical", severities: { critical: 1 } })
  })
})

describe("compareAlertUrgency", () => {
  const a = (externalId: string, severity: string | null, cvssScore: number | null, isKev = false) => ({ externalId, severity, cvssScore, isKev })

  it("orders KEV first, then severity tier, then CVSS score highest first, then id", () => {
    const sorted = [
      a("CVE-5", "HIGH", 7.5),
      a("CVE-2", "MEDIUM", 6.1),
      a("CVE-4", "CRITICAL", 9.1),
      a("CVE-1", "LOW", 2.0, true),
      a("CVE-3", "CRITICAL", 9.8),
      a("CVE-7", null, null),
      a("CVE-6", "HIGH", 7.5),
    ].sort(compareAlertUrgency)
    expect(sorted.map((x) => x.externalId)).toEqual(["CVE-1", "CVE-3", "CVE-4", "CVE-5", "CVE-6", "CVE-2", "CVE-7"])
  })

  it("tiers by the severity word, not by re-bucketing the score", () => {
    // A CVSS v2 10.0 rated HIGH sorts as High, below a Critical of 9.0.
    const sorted = [a("v2", "HIGH", 10), a("v3", "CRITICAL", 9.0)].sort(compareAlertUrgency)
    expect(sorted.map((x) => x.externalId)).toEqual(["v3", "v2"])
  })
})

describe("no-fix groups count what the asset's own data says about living with the findings", () => {
  it("counts alerts in an OS package nothing depends on, and in a package no process had loaded", () => {
    const alerts = [
      alert({ packageName: "libexpat1", packageVersion: "2.7.1-2", ecosystem: "Debian:13", fixedVersion: null, fixStatus: "affected" }),
      alert({ packageName: "libssl3t64", packageVersion: "3.5.1-1", ecosystem: "Debian:13", fixedVersion: null, fixStatus: "affected" }),
      alert({ packageName: "curl", packageVersion: "8.14.1-2", ecosystem: "Debian:13", fixedVersion: null, fixStatus: "affected" }),
      // A language package: direct means declared by the project, which is not "nothing depends on it".
      alert({ packageName: "lodash", packageVersion: "4.17.21", ecosystem: "npm", fixedVersion: null, fixStatus: null }),
    ]
    const packages: RemediationPackageInput[] = [
      { ...pkg("libexpat1", "2.7.1-2", true, [], "Debian:13"), inUse: false },
      { ...pkg("libssl3t64", "3.5.1-1", false, [], "Debian:13"), inUse: true },
      { ...pkg("curl", "8.14.1-2", true, [], "Debian:13"), inUse: null },
      { ...pkg("lodash", "4.17.21", true), inUse: null },
    ]
    const plan = buildRemediationPlan(alerts, packages)
    const byStatus = Object.fromEntries(plan.noFix.map((g) => [g.key, g]))
    expect(byStatus["affected"]).toMatchObject({ notDependedOn: 2, notInUse: 1 })
    expect(byStatus[""]).toMatchObject({ notDependedOn: 0, notInUse: 0 })
  })
})

describe("buildRemediationPlan counts findings by source package", () => {
  it("counts the binary packages of one source, version and vulnerability once, at their most severe tier", () => {
    const kernel = (packageName: string, externalId: string, over: Partial<RemediationAlertInput> = {}) => alert({
      packageName, packageVersion: "5.14.0-611.el9", ecosystem: "Red Hat:9", sourcePackage: "kernel",
      externalId, fixedVersion: "5.14.0-612.el9", ...over,
    })
    const plan = buildRemediationPlan([
      kernel("kernel", "CVE-2026-1", { severity: "MEDIUM" }),
      kernel("kernel-core", "CVE-2026-1", { severity: "HIGH", isKev: true }),
      kernel("kernel-modules", "CVE-2026-1", { severity: "MEDIUM" }),
      kernel("kernel", "CVE-2026-2", { severity: "LOW" }),
      kernel("kernel-core", "CVE-2026-2", { severity: "LOW" }),
    ], [pkg("kernel", "5.14.0-611.el9", null, [], "Red Hat:9"), pkg("kernel-core", "5.14.0-611.el9", null, [], "Red Hat:9"), pkg("kernel-modules", "5.14.0-611.el9", null, [], "Red Hat:9")])
    expect(plan.actions).toHaveLength(1)
    expect(plan.actions[0]).toMatchObject({
      alertIds: expect.any(Array), kev: 1,
      findings: 2, kevFindings: 1,
      findingSeverities: { critical: 0, high: 1, medium: 0, low: 1, na: 0 },
    })
    expect(plan.actions[0].alertIds).toHaveLength(5)
  })
})

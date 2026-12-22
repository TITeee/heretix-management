import { describe, it, expect } from "vitest"
import { countFixSources, countFixSourcesByFinding, distroAdvisoryOf, distroAdvisoryUrl, countDistroData, distroDataKey, distroDataOf, fixSourceOf, mergeDistroData, packageDistroData } from "@/lib/fix-source"

describe("distroAdvisoryOf", () => {
  it("picks the distro's own advisory from the aliases", () => {
    expect(distroAdvisoryOf("AlmaLinux:8", ["CVE-2026-92709", "ALSA-2026:106287"])).toBe("ALSA-2026:106287")
    expect(distroAdvisoryOf("Rocky Linux:9", ["CVE-2026-1", "RLSA-2026:1234"])).toBe("RLSA-2026:1234")
  })

  it("takes the latest of several, in numeric order", () => {
    expect(distroAdvisoryOf("AlmaLinux:9", ["ALSA-2026:99112", "ALBA-2026:102172"])).toBe("ALBA-2026:102172")
  })

  it("ignores another distro's ids, and ecosystems that borrow nothing", () => {
    expect(distroAdvisoryOf("AlmaLinux:8", ["RLSA-2026:1234", "RHSA-2026:104824"])).toBeNull()
    expect(distroAdvisoryOf("Red Hat:9", ["RHSA-2026:104824"])).toBeNull()
    expect(distroAdvisoryOf("Debian:13", ["DSA-6001-1"])).toBeNull()
    expect(distroAdvisoryOf("AlmaLinux:8", undefined)).toBeNull()
  })
})

describe("fixSourceOf", () => {
  it("says whose advisory an AlmaLinux / Rocky Linux fix rests on", () => {
    expect(fixSourceOf({ ecosystem: "AlmaLinux:8", fixedVersion: "1.0", distroAdvisory: "ALSA-2026:1" })).toBe("distro")
    expect(fixSourceOf({ ecosystem: "Rocky Linux:9", fixedVersion: "1.0", distroAdvisory: null })).toBe("red_hat")
  })

  it("says nothing without a fix, for other ecosystems, or when the field was not loaded", () => {
    expect(fixSourceOf({ ecosystem: "AlmaLinux:8", fixedVersion: null, distroAdvisory: null })).toBeNull()
    expect(fixSourceOf({ ecosystem: "Red Hat:9", fixedVersion: "1.0", distroAdvisory: null })).toBeNull()
    expect(fixSourceOf({ ecosystem: "AlmaLinux:8", fixedVersion: "1.0" })).toBeNull()
  })
})

describe("distroAdvisoryUrl", () => {
  it("links the distro's errata page", () => {
    expect(distroAdvisoryUrl("AlmaLinux:8", "ALSA-2026:106287")).toBe("https://errata.almalinux.org/8/ALSA-2026-106287.html")
    expect(distroAdvisoryUrl("AlmaLinux:9.6", "ALSA-2026:1")).toBe("https://errata.almalinux.org/9/ALSA-2026-1.html")
    expect(distroAdvisoryUrl("Rocky Linux:9", "RLSA-2026:1234")).toBe("https://errata.rockylinux.org/RLSA-2026:1234")
    expect(distroAdvisoryUrl("Debian:13", "DSA-1")).toBeNull()
  })
})

const alert = (packageName: string, fixedVersion: string | null, distroAdvisory: string | null, findingKey: string | null = null) =>
  ({ packageName, ecosystem: "AlmaLinux:8", fixedVersion, distroAdvisory, findingKey, sourcePackage: "kernel" })

describe("countFixSources", () => {
  it("counts each package's fixes by source, and leaves out alerts with no fix", () => {
    const counts = countFixSources([
      alert("firefox", "153.8.0", null), alert("firefox", "153.8.0", null), alert("firefox", null, null),
      alert("rsyslog", "8.2102.0", "ALSA-2026:106287"),
    ], (a) => a.packageName)
    expect(counts.get("firefox")).toEqual({ distro: 0, redHat: 2 })
    expect(counts.get("rsyslog")).toEqual({ distro: 1, redHat: 0 })
  })

  it("counts findings once, as the distro's when any of its packages is", () => {
    const counts = countFixSourcesByFinding([
      alert("kernel", "4.18", "ALSA-2026:107608", "k1"), alert("kernel-core", "4.18", null, "k1"),
      alert("kernel", "4.18", null, "k2"), alert("kernel-core", "4.18", null, "k2"),
    ], (a) => a.sourcePackage)
    expect(counts.get("kernel")).toEqual({ distro: 1, redHat: 1 })
  })
})

describe("distroDataOf", () => {
  it("is distro when the distro's own advisory matched, red_hat otherwise, with or without a fix", () => {
    expect(distroDataOf({ ecosystem: "AlmaLinux:8", distroAdvisory: "ALSA-2026:1" })).toBe("distro")
    expect(distroDataOf({ ecosystem: "Rocky Linux:9", distroAdvisory: null })).toBe("red_hat")
    expect(distroDataOf({ ecosystem: "AlmaLinux:9", distroAdvisory: "" })).toBe("red_hat")
  })

  it("is null for other ecosystems and when distroAdvisory was not loaded", () => {
    expect(distroDataOf({ ecosystem: "Red Hat:9", distroAdvisory: null })).toBeNull()
    expect(distroDataOf({ ecosystem: "AlmaLinux:9" })).toBeNull()
  })
})

describe("packageDistroData", () => {
  const alma = (distroAdvisory: string | null) => ({ ecosystem: "AlmaLinux:8", distroAdvisory })
  it("is distro when any finding has the distro's advisory, red_hat when none does, null with no such alerts", () => {
    expect(packageDistroData([alma(null), alma("ALSA-2026:2"), alma(null)])).toBe("distro")
    expect(packageDistroData([alma(null), alma(null)])).toBe("red_hat")
    expect(packageDistroData([{ ecosystem: "npm", distroAdvisory: null }])).toBeNull()
    expect(packageDistroData([])).toBeNull()
  })
})

describe("mergeDistroData", () => {
  it("is distro when any package is, red_hat when one is and none is distro, null otherwise", () => {
    expect(mergeDistroData(["red_hat", "distro", null])).toBe("distro")
    expect(mergeDistroData(["red_hat", undefined, null])).toBe("red_hat")
    expect(mergeDistroData([null, undefined])).toBeNull()
  })
})

describe("countDistroData", () => {
  const a = (distroAdvisory: string | null, findingKey: string | null, severity: string, isKev = false, ecosystem = "AlmaLinux:8") =>
    ({ ecosystem, distroAdvisory, findingKey, severity, cvssScore: null, isKev, packageName: "kernel", sourcePackage: null })
  it("summarizes the alerts of each choice by severity and KEV, per binary package and as findings", () => {
    const counts = countDistroData([
      a("ALSA-2026:1", "f1", "HIGH", true), a("ALSA-2026:1", "f1", "HIGH", true), // one finding, two binary packages
      a(null, "f2", "CRITICAL"), a(null, null, "LOW"),                            // a finding with no key counts alone
      a(null, "f3", "CRITICAL", false, "npm"),                                     // not AlmaLinux / Rocky Linux
    ])
    expect(counts.distro.binary).toEqual({ summary: { HIGH: 2 }, kevCount: 2, total: 2 })
    expect(counts.distro.source).toEqual({ summary: { HIGH: 1 }, kevCount: 1, total: 1 })
    expect(counts.red_hat.binary).toEqual({ summary: { CRITICAL: 1, LOW: 1 }, kevCount: 0, total: 2 })
    expect(counts["distro,red_hat"].source.total).toBe(3)
  })

  it("keys a selection in the filter's order", () => {
    expect(distroDataKey(new Set(["red_hat", "distro"]))).toBe("distro,red_hat")
    expect(distroDataKey(new Set(["red_hat"]))).toBe("red_hat")
    expect(distroDataKey(new Set())).toBe("")
  })
})

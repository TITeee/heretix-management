import { describe, it, expect } from "vitest"
import { countFixSources, countFixSourcesByFinding, distroAdvisoryOf, distroAdvisoryUrl, fixSourceOf } from "@/lib/fix-source"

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

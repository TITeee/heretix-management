import { describe, expect, it } from "vitest"
import { findInactiveKernels, kernelFamily } from "@/lib/inactive-kernel"

const pkg = (name: string, version: string, inUse: boolean | null) => ({ name, version, inUse })
const names = (pkgs: { name: string; version: string }[]) => pkgs.map((p) => `${p.name} ${p.version}`).sort()

describe("kernelFamily", () => {
  it("names the rpm kernel packages as themselves", () => {
    expect(kernelFamily("kernel-core")).toBe("kernel-core")
    expect(kernelFamily("kernel-modules-extra")).toBe("kernel-modules-extra")
  })

  it("groups dpkg kernels, whose version is in the name, by their part", () => {
    expect(kernelFamily("linux-image-6.8.0-45-generic")).toBe("linux-image")
    expect(kernelFamily("linux-image-unsigned-6.8.0-45-generic")).toBe("linux-image")
    expect(kernelFamily("linux-modules-6.8.0-45-generic")).toBe("linux-modules")
    expect(kernelFamily("linux-modules-extra-6.8.0-45-generic")).toBe("linux-modules-extra")
  })

  it("leaves everything else alone", () => {
    expect(kernelFamily("linux-image-generic")).toBeNull() // meta package
    expect(kernelFamily("kernel-headers")).toBeNull()
    expect(kernelFamily("kernel-tools")).toBeNull()
    expect(kernelFamily("bash")).toBeNull()
  })
})

describe("findInactiveKernels", () => {
  it("finds the previous rpm kernel, not the running one", () => {
    const pkgs = [
      pkg("kernel-core", "4.18.0-553.190.1.el8_10", true),
      pkg("kernel-core", "4.18.0-553.el8_10", false),
      pkg("kernel", "4.18.0-553.190.1.el8_10", true),
      pkg("kernel", "4.18.0-553.el8_10", false),
      pkg("kernel-tools", "4.18.0-553.190.1.el8_10", false),
      pkg("bash", "4.4.20-5.el8", true),
    ]
    expect(names(findInactiveKernels(pkgs))).toEqual(["kernel 4.18.0-553.el8_10", "kernel-core 4.18.0-553.el8_10"])
  })

  it("finds the other dpkg kernels, whose names differ by version", () => {
    const pkgs = [
      pkg("linux-image-6.8.0-45-generic", "6.8.0-45.45", true),
      pkg("linux-image-6.8.0-40-generic", "6.8.0-40.40", false),
      pkg("linux-modules-6.8.0-45-generic", "6.8.0-45.45", true),
      pkg("linux-modules-6.8.0-40-generic", "6.8.0-40.40", false),
      pkg("linux-image-generic", "6.8.0.45.47", null),
    ]
    expect(names(findInactiveKernels(pkgs))).toEqual([
      "linux-image-6.8.0-40-generic 6.8.0-40.40",
      "linux-modules-6.8.0-40-generic 6.8.0-40.40",
    ])
  })

  it("sets nothing aside when no kernel of the family is known to run", () => {
    // Another tool's SBOM, an older heretix-cli or an image: no verdict, no guess.
    expect(findInactiveKernels([pkg("kernel", "1", null), pkg("kernel", "2", null)])).toEqual([])
    // Verdicts, but none running (a package that was not loaded as a kernel).
    expect(findInactiveKernels([pkg("kernel", "1", false), pkg("kernel", "2", false)])).toEqual([])
  })

  it("judges each part on its own", () => {
    // kernel-modules has a running version, kernel-modules-extra has none: only the first is judged.
    const pkgs = [
      pkg("kernel-modules", "1", true),
      pkg("kernel-modules", "2", false),
      pkg("kernel-modules-extra", "1", false),
      pkg("kernel-modules-extra", "2", false),
    ]
    expect(names(findInactiveKernels(pkgs))).toEqual(["kernel-modules 2"])
  })

  it("keeps a not-yet-booted new kernel's counterpart honest: the running (old) one stays, the new one is set aside", () => {
    const pkgs = [pkg("kernel-core", "old", true), pkg("kernel-core", "new", false)]
    expect(names(findInactiveKernels(pkgs))).toEqual(["kernel-core new"])
  })
})

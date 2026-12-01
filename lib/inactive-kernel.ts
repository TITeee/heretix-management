import { prisma } from "@/lib/db"

/**
 * An installed kernel that is not the one the host booted. A package manager keeps
 * the previous kernels (dnf's installonly_limit, apt's old linux-image packages), so
 * after an update and a reboot the SBOM lists the new kernel and the old one(s). Only
 * the running kernel executes; every CVE of the kernel line would otherwise be raised
 * once per installed kernel.
 *
 * heretix-cli marks the running kernel's packages `heretix:in-use=true` and those of
 * every other installed kernel `false` (docs/sbom.md there). A package is an inactive
 * kernel when it is such a `false` AND the same SBOM names a running kernel (`true`) in
 * its family. Without a running one nothing is inactive: an SBOM from another tool,
 * an older heretix-cli, or an image says nothing about which kernel boots, and a scan
 * must not close every kernel finding on a guess.
 *
 * The setting is on unless switched off, so an upgrade changes the next scan of a host
 * that keeps old kernels; the alerts closed that way say why and are reopened by the
 * scan that finds the kernel running again.
 */
export const EXCLUDE_INACTIVE_KERNELS_KEY = "EXCLUDE_INACTIVE_KERNELS"

/** Package.category of an inactive kernel, set by a scan (never by an SBOM import). */
export const INACTIVE_KERNEL_CATEGORY = "kernel-inactive"

export async function isInactiveKernelExclusionOn(): Promise<boolean> {
  const row = await prisma.setting.findUnique({ where: { key: EXCLUDE_INACTIVE_KERNELS_KEY }, select: { value: true } })
  return row?.value !== "false"
}

// The rpm packages heretix-cli gives an in-use verdict (kernel image and modules).
const RPM_KERNEL_NAMES = new Set([
  "kernel",
  "kernel-core",
  "kernel-modules",
  "kernel-modules-core",
  "kernel-modules-extra",
])

/**
 * What a package is a kernel part of, or null: its own name for rpm (every kernel
 * version is the same name), the part for dpkg, where the kernel version is in the
 * name (linux-image-6.8.0-45-generic). The meta packages (linux-image-generic) have
 * no version in the name and no verdict, so they never match.
 */
export function kernelFamily(name: string): string | null {
  if (RPM_KERNEL_NAMES.has(name)) return name
  if (/^linux-image(-unsigned)?-\d/.test(name)) return "linux-image"
  if (/^linux-modules-extra-\d/.test(name)) return "linux-modules-extra"
  if (/^linux-modules-\d/.test(name)) return "linux-modules"
  return null
}

type KernelCandidate = { name: string; version: string; inUse: boolean | null }

/** The packages among `pkgs` that are an inactive kernel: see the top of this file. */
export function findInactiveKernels<T extends KernelCandidate>(pkgs: T[]): T[] {
  const running = new Set<string>()
  for (const p of pkgs) {
    const family = kernelFamily(p.name)
    if (family && p.inUse === true) running.add(family)
  }
  return pkgs.filter((p) => {
    const family = kernelFamily(p.name)
    return family !== null && p.inUse === false && running.has(family)
  })
}

/**
 * OS packages a container image carries but does not run: kernel packages and
 * headers (the host's kernel is what runs in a container), and build tooling a
 * build stage left behind (compilers, linkers, -dev/-devel header packages).
 *
 * heretix-cli tags them itself (its collector/classify.go), with the
 * heretix:category property and scope=excluded, so they are not scanned. Other
 * scanners' SBOMs (Trivy, Syft) carry no such tag, so an image of theirs was
 * scanned in full. convertCycloneDXToInventory() applies these same rules to a
 * container image SBOM that heretix-cli did not write.
 *
 * Kept in step with heretix-cli's classifyNonRuntime(), except for the dpkg
 * Section, which other scanners do not record.
 */

export const NON_RUNTIME_KERNEL = "kernel"
export const NON_RUNTIME_BUILD = "build"

// Source packages whose every binary package belongs to the kernel.
const KERNEL_SOURCES = new Set(["linux", "kernel"])

// Source packages whose every binary package is build tooling. gcc, clang and
// libtool are left out: they also build runtime libraries (libgcc-s1,
// libstdc++6, libltdl7) that programs in the image link against.
const BUILD_SOURCES = new Set([
  "autoconf", "automake", "binutils", "bison", "cmake", "flex", "m4", "make", "make-dfsg", "patch", "pkgconf",
])

// Header, static-library and development subpackages, in dpkg, rpm and apk.
const BUILD_SUFFIXES = ["-dev", "-devel", "-dev-bin", "-static", "-headers"]

function isKernelHeaderName(name: string): boolean {
  if (["linux-libc-dev", "linux-headers", "linux-kernel-headers", "kernel-headers"].includes(name)) return true
  return name.startsWith("linux-headers-") || name.startsWith("kernel-devel")
}

/** "kernel", "build", or null for a package the image may run. */
export function classifyNonRuntime(name: string, sourcePackage: string | null): string | null {
  const source = sourcePackage || name
  if (KERNEL_SOURCES.has(source) || source.startsWith("linux-signed")) return NON_RUNTIME_KERNEL
  if (isKernelHeaderName(name)) return NON_RUNTIME_KERNEL
  if (BUILD_SOURCES.has(source)) return NON_RUNTIME_BUILD
  if (BUILD_SUFFIXES.some((s) => name.endsWith(s))) return NON_RUNTIME_BUILD
  return null
}

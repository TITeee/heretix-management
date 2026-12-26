import type { CycloneDXComponent } from "@/lib/cyclonedx"

/**
 * The programs a Windows Server lists as installed ("Installed apps"), which heretix-cli puts in
 * its SBOM under this heretix:category. They are an inventory only: their names are free text no
 * vulnerability source uses, so they are kept in a table of their own (InstalledProgram), away
 * from the packages, and no count, scan or export of packages sees them.
 */
const INSTALLED_PROGRAM_CATEGORY = "installed-program"

export type InstalledProgramInput = { name: string; version: string; publisher: string | null; installedFor: string[] }

export function isInstalledProgram(c: CycloneDXComponent): boolean {
  return c.properties?.some((p) => p.name === "heretix:category" && p.value === INSTALLED_PROGRAM_CATEGORY) ?? false
}

/** The installed programs among an SBOM's components, once per name and version. */
export function installedProgramsOf(components: CycloneDXComponent[]): InstalledProgramInput[] {
  const found = new Map<string, InstalledProgramInput>()
  for (const c of components) {
    if (!isInstalledProgram(c)) continue
    const name = typeof c.name === "string" ? c.name.trim() : ""
    const version = typeof c.version === "string" ? c.version.trim() : ""
    const key = `${name}\u0000${version}`
    if (!name) continue
    // One property per account, unlike heretix-cli's comma-separated ones.
    const installedFor = (c.properties ?? [])
      .filter((p) => p.name === "heretix:installed-for" && typeof p.value === "string" && p.value.trim() !== "")
      .map((p) => p.value.trim())
    const same = found.get(key)
    if (same) {
      same.installedFor = [...new Set([...same.installedFor, ...installedFor])]
      continue
    }
    const publisher = typeof c.supplier?.name === "string" ? c.supplier.name.trim() : ""
    found.set(key, { name, version, publisher: publisher || null, installedFor: [...new Set(installedFor)] })
  }
  return [...found.values()]
}

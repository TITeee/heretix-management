/**
 * The Microsoft update (KB) that brings a product to the build a remediation asks for: a Windows
 * administrator looks for a KB in Windows Update, WSUS or the catalog, not for a build.
 *
 * heretix-api's Microsoft advisories carry it per product and fixed build (rawData.fixes), so it is
 * read from there when it is shown, and nothing is stored here.
 */

export type MicrosoftUpdate = {
  product: string
  /** The build to reach: the group's target version. */
  version: string
  /** KB numbers without the prefix, ascending. Empty when none is known. */
  kbs: string[]
  /** heretix-api could not be asked, so an empty `kbs` says nothing. */
  failed: boolean
}

type DetailWithFixes = { advisoryVulnerabilities?: { source: string; rawData?: unknown }[] } | null

const SOURCE = "advisory-microsoft"
const KB = /^\d{6,8}$/

export function isWindowsServer(product: string): boolean {
  return /^Windows Server\b/i.test(product.trim())
}

/** The products heretix-api reads from Microsoft's advisories: Windows Server, .NET Framework, SQL Server, Exchange. */
export function isMicrosoftProduct(product: string): boolean {
  return isWindowsServer(product) || /^Microsoft /i.test(product.trim())
}

/** The KBs a CVE's Microsoft advisories name for this product at exactly this build. */
export function kbsOf(detail: DetailWithFixes, product: string, version: string): string[] {
  const name = product.trim().toLowerCase()
  const found = new Set<string>()
  for (const adv of detail?.advisoryVulnerabilities ?? []) {
    if (adv.source !== SOURCE) continue
    const fixes = (adv.rawData as { fixes?: unknown } | null | undefined)?.fixes
    if (!Array.isArray(fixes)) continue
    for (const f of fixes as ({ product?: unknown; fixedBuild?: unknown; kb?: unknown } | null)[]) {
      if (typeof f?.product !== "string" || typeof f.kb !== "string") continue
      if (f.product.trim().toLowerCase() === name && f.fixedBuild === version && KB.test(f.kb)) found.add(f.kb)
    }
  }
  return [...found].sort((a, b) => Number(a) - Number(b))
}

export function catalogUrl(kb: string): string {
  return `https://www.catalog.update.microsoft.com/Search.aspx?q=KB${kb}`
}

/** What does as well as the KB itself: Windows Server and .NET Framework updates are cumulative. */
export function laterUpdateText(product: string): string {
  return isWindowsServer(product) || /\.NET Framework/i.test(product) ? "any later cumulative update" : "a later update of the same line"
}

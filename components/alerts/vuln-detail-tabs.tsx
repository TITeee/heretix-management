"use client"

import { Badge } from "@/components/ui/badge"
import { Skeleton } from "@/components/ui/skeleton"
import { FaTriangleExclamation } from "react-icons/fa6"
import { SEVERITY_COLORS, getAlertSeverityTier, type SeverityTier } from "@/lib/severity"
import { CvssVectorTooltip } from "@/components/alerts/cvss-vector-tooltip"
import { osvDistroRatings } from "@/lib/distro-priority"
import { cnaModules } from "@/lib/cna-modules"
import { fixStatusLabel } from "@/lib/fix-status"
import { isOwnAdvisory, isOwnAdvisoryProduct, type AdvisoryAlert } from "@/lib/advisory-own"
import { collectWorkarounds } from "@/lib/workarounds"
import { copyrightMessageOf, copyrightNoticesOf } from "@/lib/advisory-copyright"
import { ownVersions, osvRangeLabel, isOwnOsvPackage, ownOsvRecordsFirst } from "@/lib/osv-own-versions"

export type NvdPackage = {
  cpe: string | null
  vendor: string | null
  packageName: string
  ecosystem: string | null
  versionStartIncluding: string | null
  versionStartExcluding: string | null
  versionEndIncluding: string | null
  versionEndExcluding: string | null
}

export type OsvPackage = {
  ecosystem: string
  packageName: string
  introducedVersion: string | null
  fixedVersion: string | null
  lastAffectedVersion: string | null
  /** Debian's per-release urgency; older heretix-api omits it. */
  distroPriority?: string | null
}

export type CvssMetric = {
  source: string
  type: string
  // v3.x/v4.0 put baseSeverity inside cvssData; NVD's v2 metric puts it on
  // the metric itself (cvssData has none).
  cvssData: { vectorString: string; baseScore: number; baseSeverity?: string }
  baseSeverity?: string
  exploitabilityScore: number
  impactScore: number
}

export type NvdRawData = {
  vulnStatus?: string
  references?: Array<{ url: string; source?: string; tags?: string[] }>
  weaknesses?: Array<{ type: string; description: Array<{ lang: string; value: string }> }>
  metrics?: {
    cvssMetricV31?: CvssMetric[]
    cvssMetricV2?: CvssMetric[]
  }
}

export type OsvRawData = {
  details?: string
  references?: Array<{ type: string; url: string }>
  affected?: Array<{ package?: { ecosystem?: string; name?: string }; versions?: string[] }>
  severity?: Array<{ type: string; score: string }>
}

export type AdvisoryAffectedProduct = {
  vendor: string
  product: string
  versionStart: string | null
  versionEnd: string | null
  versionFixed: string | null
  lastAffected: string | null
  affectedVersions: string[]
  patchAvailable: boolean | null
  /** Why there is no fix (lib/fix-status.ts); Red Hat VEX rows only. Older heretix-api omits it. */
  fixStatus?: string | null
  fixStatusDetail?: string | null
}

export type AdvisoryVulnerability = {
  id: string
  source: string
  externalId: string
  cveId: string | null
  severity: string | null
  cvssScore: number | null
  cvssVector: string | null
  summary: string | null
  description: string | null
  url: string | null
  workaround: string | null
  solution: string | null
  publishedAt: string | null
  affectedProducts: AdvisoryAffectedProduct[]
  // Vendor-specific fields the fetcher didn't normalize into the columns above.
  // Read out of it: zabbix_component (Zabbix's affected-component tag, e.g.
  // "Frontend", "Agent2") and copyrights (a Wordfence record's notices).
  rawData?: Record<string, unknown> | null
}

// Shown under a record that carries copyright notices (Wordfence: Defiant's, and MITRE's for
// a CVE). Their license asks that the notices and the license go with the record; the link
// to the record is its Reference above. The notice lines are always shown; only the long
// license text is folded away, to open on demand.
function CopyrightSection({ rawData }: { rawData: AdvisoryVulnerability["rawData"] }) {
  const notices = copyrightNoticesOf(rawData)
  if (notices.length === 0) return null
  const message = copyrightMessageOf(rawData)
  return (
    <section className="space-y-2">
      <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Copyright</h3>
      {message && <p className="text-xs text-muted-foreground">{message}</p>}
      {notices.map((n) => (
        <div key={n.notice} className="space-y-1">
          <p className="text-xs font-medium">{n.notice}</p>
          {n.license && (
            <details className="text-xs text-muted-foreground">
              <summary className="cursor-pointer">License</summary>
              <p className="mt-1 leading-relaxed">{n.license}</p>
            </details>
          )}
          {n.licenseUrl && (
            <a href={n.licenseUrl} target="_blank" rel="noopener noreferrer" className="text-xs text-primary hover:underline break-all">
              {n.licenseUrl}
            </a>
          )}
        </div>
      ))}
    </section>
  )
}

function getZabbixComponents(rawData: AdvisoryVulnerability["rawData"]): string[] {
  const v = rawData?.zabbix_component
  if (!Array.isArray(v)) return []
  return v.filter((c): c is string => typeof c === "string" && c.length > 0)
}

// Products as the CNA itself declared them in the CVE Record, which is the only
// product data available for CVEs NVD has not CPE-enriched. Unlike the advisory
// tables these names are free-form, so vendor is what tells two identically
// named products apart ("CMS" is used by 29 different vendors).
export type CnaAffectedProduct = {
  vendor: string
  product: string
  packageName: string | null
  versionType: string | null
  versionStart: string | null
  versionEnd: string | null
  lastAffected: string | null
  affectedVersions: string[]
  /** versionEnd is where heretix ended a range the CNA left open, not a fix (heretix-api's CnaAffectedRow.noFix). Older heretix-api omits it. */
  noFix?: boolean
  /** F5's Engineering Hotfixes for the range: builds for one release, not a fix version. Older heretix-api omits them. */
  hotfixes?: string[]
}

export type VulnDetail = {
  cveId: string | null
  osvId: string | null
  kevDateAdded: string | null
  kevDueDate: string | null
  kevProduct: string | null
  kevVendor: string | null
  kevShortDesc: string | null
  kevRequiredAction: string | null
  nvdVulnerability: {
    cveId: string
    severity: string | null
    cvssScore: number | null
    cvssVector: string | null
    summary: string | null
    publishedAt: string | null
    modifiedAt: string | null
    affectedPackages: NvdPackage[]
    rawData: NvdRawData
  } | null
  osvVulnerabilities: Array<{
    osvId: string
    aliases: unknown
    ecosystem: string | null
    packageName: string | null
    summary: string | null
    publishedAt: string | null
    severity: string | null
    /** Ubuntu's per-record priority; older heretix-api omits it. */
    distroPriority?: string | null
    affectedPackages: OsvPackage[]
    rawData: OsvRawData
  }>
  advisoryVulnerabilities: AdvisoryVulnerability[]
  cnaVulnerability: {
    cveId: string
    cnaShortName: string
    datePublished: string | null
    dateUpdated: string | null
    affectedProducts: CnaAffectedProduct[]
    /** The CNA's own declaration, with the modules it scopes the CVE to; older heretix-api omits it. */
    rawAffected?: unknown
  } | null
  /**
   * The CNA's own workaround and solution from the CVE Record, verbatim, and the CNA that wrote
   * them. Kept for every CVE, also one with no cnaVulnerability; older heretix-api omits them.
   */
  cnaWorkaround?: string | null
  cnaSolution?: string | null
  cnaProvider?: string | null
  /** CISA Vulnrichment's SSVC assessment (the raw axes, no decision); older heretix-api omits it. */
  ssvcExploitation?: string | null
  ssvcAutomatable?: string | null
  ssvcTechnicalImpact?: string | null
  ssvcTimestamp?: string | null
}

const TIER_WORD: Record<SeverityTier, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", na: "n/a" }

/**
 * A CVSS score, coloured by its severity tier (getAlertSeverityTier): the
 * severity decides the colour, the score is only the label. So a CVSS v2 10.0
 * that v2 rates HIGH is a High-coloured "10.0", not a Critical one. With no
 * score it shows the tier's name, or "n/a" with neither.
 */
export function SeverityBadge({ score, severity }: { score: number | null; severity: string | null | undefined }) {
  const tier = getAlertSeverityTier(severity, score)
  // Filled from SEVERITY_COLORS like the other tiers rather than left as an outline
  // badge, so an unrated finding reads as the same "N/A" the dashboard charts show.
  // Dark text, not the white the others use: SEVERITY_COLORS.na is a light grey.
  return (
    <Badge style={{ backgroundColor: SEVERITY_COLORS[tier] }} className={tier === "na" ? "text-neutral-900" : "text-white"}>
      {score ? score.toFixed(1) : TIER_WORD[tier]}
    </Badge>
  )
}

/**
 * The value of a CVSS row: the score, coloured by its tier, or "n/a" when the source gives
 * none. A source with only a severity (nginx.org, an NVD record with no metrics) used to show
 * that severity here, which read as a CVSS rating nobody had made; the Severity row beside it
 * carries the severity.
 */
export function CvssScore({ score, severity }: { score: number | null | undefined; severity: string | null | undefined }) {
  if (score == null) return <span>n/a</span>
  return <SeverityBadge score={score} severity={severity} />
}

export function DetailSkeleton() {
  return (
    <div className="space-y-3 p-1">
      <Skeleton className="h-4 w-3/4" />
      <Skeleton className="h-4 w-1/2" />
      <Skeleton className="h-4 w-2/3" />
      <Skeleton className="h-16 w-full mt-4" />
    </div>
  )
}

function NvdRefTag({ tag }: { tag: string }) {
  const lower = tag.toLowerCase()
  if (lower === "patch") return <Badge className="bg-green-600 text-white text-xs">{tag}</Badge>
  if (lower === "exploit") return <Badge className="bg-red-600 text-white text-xs">{tag}</Badge>
  if (lower.includes("vendor advisory")) return <Badge className="bg-blue-600 text-white text-xs">{tag}</Badge>
  return <Badge variant="outline" className="text-xs">{tag}</Badge>
}

export function NvdTab({ detail, loading, error }: { detail: VulnDetail | null; loading: boolean; error?: boolean }) {
  if (loading) return <DetailSkeleton />

  const nvd = detail?.nvdVulnerability
  if (!nvd) {
    return <p className="text-sm text-muted-foreground py-2">{error ? "Failed to retrieve data from heretix-api." : "No NVD data available."}</p>
  }

  const raw = nvd.rawData
  const allCvssMetrics = [
    ...(raw?.metrics?.cvssMetricV31 ?? []).map(m => ({ ...m, version: "3.1" })),
    ...(raw?.metrics?.cvssMetricV2 ?? []).map(m => ({ ...m, version: "2.0" })),
  ]

  return (
    <div className="space-y-6 text-sm">
      {/* Details */}
      <section className="space-y-2">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Details</h3>
        <div className="space-y-2">
          {raw?.vulnStatus && (
            <div className="flex items-center gap-2">
              <span className="w-28 text-muted-foreground shrink-0">Status</span>
              <span>{raw.vulnStatus}</span>
            </div>
          )}
          <div className="flex items-center gap-2">
            <span className="w-28 text-muted-foreground shrink-0">CVSS</span>
            <div className="flex items-center gap-2">
              <CvssScore score={nvd.cvssScore} severity={nvd.severity} />
              {nvd.cvssVector && <CvssVectorTooltip vector={nvd.cvssVector} />}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="w-28 text-muted-foreground shrink-0">Severity</span>
            <span>{nvd.severity ?? "n/a"}</span>
          </div>
          {nvd.publishedAt && (
            <div className="flex items-center gap-2">
              <span className="w-28 text-muted-foreground shrink-0">Published</span>
              <span>{new Date(nvd.publishedAt).toLocaleDateString("en-US")}</span>
            </div>
          )}
          {nvd.modifiedAt && (
            <div className="flex items-center gap-2">
              <span className="w-28 text-muted-foreground shrink-0">Modified</span>
              <span>{new Date(nvd.modifiedAt).toLocaleDateString("en-US")}</span>
            </div>
          )}
          {nvd.summary && (
            <div className="flex gap-2">
              <span className="w-28 text-muted-foreground shrink-0">Summary</span>
              <span className="text-xs leading-relaxed">{nvd.summary}</span>
            </div>
          )}
        </div>
      </section>

      {/* CVSS Metrics */}
      {allCvssMetrics.length > 0 && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">CVSS Metrics</h3>
          <div className="space-y-3">
            {allCvssMetrics.map((m, i) => (
              <div key={i} className="rounded-md border p-3 space-y-2 text-xs">
                <div className="flex items-center gap-2 flex-wrap">
                  <Badge variant="outline">CVSS v{m.version}</Badge>
                  <Badge variant={m.type === "Primary" ? "secondary" : "outline"}>{m.type}</Badge>
                  <span className="text-muted-foreground">{m.source}</span>
                </div>
                <div className="grid grid-cols-2 gap-x-4 gap-y-1">
                  <div className="flex items-center gap-2">
                    <span className="text-muted-foreground">Base Score</span>
                    {/* Each version's own rating: a v2 10.0 is HIGH on the v2 scale. */}
                    <SeverityBadge score={m.cvssData.baseScore} severity={m.cvssData.baseSeverity ?? m.baseSeverity} />
                    <span className="text-muted-foreground">{m.cvssData.baseSeverity ?? m.baseSeverity}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-muted-foreground">Exploitability</span>
                    <span className="font-mono">{m.exploitabilityScore?.toFixed(2) ?? "n/a"}</span>
                  </div>
                  <div className="col-span-2 flex items-center gap-2">
                    <span className="text-muted-foreground">Impact</span>
                    <span className="font-mono">{m.impactScore?.toFixed(2) ?? "n/a"}</span>
                  </div>
                  <div className="col-span-2 flex gap-2">
                    <span className="text-muted-foreground shrink-0">Vector</span>
                    <span className="font-mono break-all">{m.cvssData.vectorString}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* CISA KEV */}
      {detail?.kevProduct && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">CISA KEV</h3>
          <div className="space-y-2">
            {detail.kevVendor && (
              <div className="flex items-center gap-2">
                <span className="w-28 text-muted-foreground shrink-0">Vendor</span>
                <span>{detail.kevVendor}</span>
              </div>
            )}
            {detail.kevProduct && (
              <div className="flex items-center gap-2">
                <span className="w-28 text-muted-foreground shrink-0">Product</span>
                <span>{detail.kevProduct}</span>
              </div>
            )}
            {detail.kevShortDesc && (
              <div className="flex gap-2">
                <span className="w-28 text-muted-foreground shrink-0">Description</span>
                <span className="text-xs leading-relaxed">{detail.kevShortDesc}</span>
              </div>
            )}
            {detail.kevRequiredAction && (
              <div className="flex gap-2">
                <span className="w-28 text-muted-foreground shrink-0">Action Required</span>
                <span className="text-xs leading-relaxed">{detail.kevRequiredAction}</span>
              </div>
            )}
            {detail.kevDueDate && (
              <div className="flex items-center gap-2">
                <span className="w-28 text-muted-foreground shrink-0">Due Date</span>
                <span className="text-red-600 font-medium">{new Date(detail.kevDueDate).toLocaleDateString("en-US")}</span>
              </div>
            )}
          </div>
        </section>
      )}

      {/* CWE */}
      {raw?.weaknesses && raw.weaknesses.length > 0 && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Weaknesses (CWE)</h3>
          <div className="flex flex-wrap gap-2">
            {raw.weaknesses.map((w, i) =>
              w.description.filter(d => d.lang === "en").map((d, j) => (
                <div key={`${i}-${j}`} className="flex items-center gap-1.5">
                  <Badge variant={w.type === "Primary" ? "secondary" : "outline"} className="font-mono">{d.value}</Badge>
                  <span className="text-xs text-muted-foreground">{w.type}</span>
                </div>
              ))
            )}
          </div>
        </section>
      )}

      {nvd.affectedPackages.length > 0 && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Affected Packages ({nvd.affectedPackages.length})</h3>
          <div className="rounded-md border overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b bg-muted/50">
                  <th className="px-3 py-2 text-left font-medium">Vendor / Product</th>
                  <th className="px-3 py-2 text-left font-medium">Version Range</th>
                  <th className="px-3 py-2 text-left font-medium">CPE</th>
                </tr>
              </thead>
              <tbody>
                {nvd.affectedPackages.map((pkg, i) => (
                  <tr key={i} className="border-b last:border-0">
                    <td className="px-3 py-2">
                      <div className="font-medium">{pkg.packageName}</div>
                      {pkg.vendor && <div className="text-muted-foreground">{pkg.vendor}</div>}
                    </td>
                    <td className="px-3 py-2 font-mono text-muted-foreground">
                      {pkg.versionStartIncluding && <div>≥ {pkg.versionStartIncluding}</div>}
                      {pkg.versionStartExcluding && <div>&gt; {pkg.versionStartExcluding}</div>}
                      {pkg.versionEndIncluding && <div>≤ {pkg.versionEndIncluding}</div>}
                      {pkg.versionEndExcluding && <div>&lt; {pkg.versionEndExcluding}</div>}
                      {!pkg.versionStartIncluding && !pkg.versionStartExcluding && !pkg.versionEndIncluding && !pkg.versionEndExcluding && <span>n/a</span>}
                    </td>
                    <td className="px-3 py-2 font-mono text-muted-foreground max-w-[160px] truncate" title={pkg.cpe ?? ""}>
                      {pkg.cpe ?? "n/a"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* References */}
      {raw?.references && raw.references.length > 0 && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">References ({raw.references.length})</h3>
          <div className="max-h-64 overflow-y-auto rounded-md border divide-y">
            {raw.references.map((ref, i) => (
              <div key={i} className="px-3 py-2 space-y-1">
                <a
                  href={ref.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-xs text-primary hover:underline break-all"
                >
                  {ref.url}
                </a>
                <div className="flex flex-wrap items-center gap-1">
                  {ref.source && <span className="text-xs text-muted-foreground">{ref.source}</span>}
                  {ref.tags?.map((tag) => <NvdRefTag key={tag} tag={tag} />)}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  )
}

function OsvRefBadge({ type }: { type: string }) {
  const upper = type.toUpperCase()
  if (upper === "FIX") return <Badge className="bg-green-600 text-white text-xs shrink-0">FIX</Badge>
  if (upper === "ADVISORY") return <Badge className="bg-blue-600 text-white text-xs shrink-0">ADVISORY</Badge>
  if (upper === "REPORT") return <Badge className="bg-orange-500 text-white text-xs shrink-0">REPORT</Badge>
  return <Badge variant="outline" className="text-xs shrink-0">{type}</Badge>
}

/** What the OSV tab needs to know about the alert it is opened from, to say which of the record's entries are its own. */
export type OsvTabAlert = { ecosystem: string; packageName: string; sourcePackage?: string | null; version?: string | null }

/**
 * One OSV record can cover several releases of a distribution (DEBIAN-CVE-2026-8376 lists Debian
 * 11, 12, 13 and 14), and the record's own "ecosystem" is just the first of them. So the tab lists
 * every ecosystem the record covers, marks the alert's own, and puts the alert's entry first in the
 * table: a Debian:12 alert reads "Debian:11" at the top otherwise, and the Debian:12 row is one of
 * four that look alike.
 */
const isOwnEntry = isOwnOsvPackage

export function OsvTab({ detail, loading, error, alert }: { detail: VulnDetail | null; loading: boolean; error?: boolean; alert?: OsvTabAlert | null }) {
  if (loading) return <DetailSkeleton />

  const osvList = ownOsvRecordsFirst(detail?.osvVulnerabilities ?? [], alert)
  if (osvList.length === 0) {
    return <p className="text-sm text-muted-foreground py-2">{error ? "Failed to retrieve data from heretix-api." : "No OSV data available."}</p>
  }

  return (
    <div className="space-y-6 text-sm">
      {osvList.map((osv) => (
        <div key={osv.osvId} className="space-y-4">
          <section className="space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Details</h3>
            <div className="space-y-2">
              <div className="flex items-center gap-2">
                <span className="w-28 text-muted-foreground shrink-0">OSV ID</span>
                <span className="font-mono text-xs">{osv.osvId}</span>
              </div>
              {Array.isArray(osv.aliases) && osv.aliases.length > 0 && (
                <div className="flex items-start gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Aliases</span>
                  <div className="flex flex-wrap gap-1">
                    {(osv.aliases as string[]).map((a) => (
                      <Badge key={a} variant="outline" className="font-mono text-xs">{a}</Badge>
                    ))}
                  </div>
                </div>
              )}
              {(() => {
                const ecosystems = [...new Set(osv.affectedPackages.map((p) => p.ecosystem))]
                if (ecosystems.length === 0 && osv.ecosystem) ecosystems.push(osv.ecosystem)
                if (ecosystems.length === 0) return null
                const lacksOwn = !!alert && !ecosystems.includes(alert.ecosystem)
                return (
                  <div className="flex items-start gap-2">
                    <span className="w-28 text-muted-foreground shrink-0 pt-0.5">{ecosystems.length > 1 ? "Ecosystems" : "Ecosystem"}</span>
                    <div className="space-y-1">
                      <div className="flex flex-wrap gap-1">
                        {ecosystems.map((e) => (
                          <Badge key={e} variant={alert?.ecosystem === e ? "default" : "outline"}>{e}</Badge>
                        ))}
                      </div>
                      {lacksOwn && (
                        <p className="text-xs text-amber-700 dark:text-amber-400">This record has no entry for {alert!.ecosystem}.</p>
                      )}
                    </div>
                  </div>
                )
              })()}
              {osv.publishedAt && (
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Published</span>
                  <span>{new Date(osv.publishedAt).toLocaleDateString("en-US")}</span>
                </div>
              )}
              {osv.rawData?.severity?.some(s => s.score.startsWith("CVSS:")) && (
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">CVSS</span>
                  <div className="flex flex-wrap items-center gap-2">
                    {osv.rawData.severity
                      .filter(s => s.score.startsWith("CVSS:"))
                      .map((s, i) => (
                        <CvssVectorTooltip key={i} vector={s.score} />
                      ))}
                  </div>
                </div>
              )}
              <div className="flex items-center gap-2">
                <span className="w-28 text-muted-foreground shrink-0">Severity</span>
                <span>{osv.severity ?? "n/a"}</span>
              </div>
              {/* Separate from Severity (the CVE-wide rating): the distro's own
                  judgement, which Ubuntu/Debian records carry instead of one. */}
              {osvDistroRatings(osv).length > 0 && (
                <div className="flex items-start gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Distro Rating</span>
                  <span className="flex flex-col">
                    {osvDistroRatings(osv).map((r) => <span key={r}>{r}</span>)}
                  </span>
                </div>
              )}
              {osv.summary && (
                <div className="flex gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Summary</span>
                  <span className="text-xs leading-relaxed">{osv.summary}</span>
                </div>
              )}
            </div>
          </section>

          {/* OSV Details (long description) */}
          {osv.rawData?.details && (
            <section className="space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Description</h3>
              <p className="text-xs leading-relaxed whitespace-pre-wrap">{osv.rawData.details}</p>
            </section>
          )}

          {osv.affectedPackages.length > 0 && (
            <section className="space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Affected Packages ({osv.affectedPackages.length})</h3>
              <div className="rounded-md border overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b bg-muted/50">
                      <th className="px-3 py-2 text-left font-medium">Ecosystem / Package</th>
                      <th className="px-3 py-2 text-left font-medium">Affected Range</th>
                      <th className="px-3 py-2 text-left font-medium">Fixed</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[...osv.affectedPackages].sort((a, b) => Number(isOwnEntry(b, alert)) - Number(isOwnEntry(a, alert))).map((pkg, i) => {
                      // OSV's "fixed" event is an exclusive upper bound (affected < fixed);
                      // "last_affected" is inclusive (affected ≤ lastAffected, and no fix is
                      // known yet). Keeping lastAffectedVersion out of the Fixed column matters
                      // here specifically: showing it there read as "fixed at this version" when
                      // it means the opposite — this version is still affected.
                      const range = osvRangeLabel(pkg)
                      const own = isOwnEntry(pkg, alert)
                      return (
                        <tr key={i} className={`border-b last:border-0 ${own ? "bg-primary/5" : ""}`}>
                          <td className="px-3 py-2">
                            <div className="flex items-center gap-2">
                              <span className="font-medium">{pkg.packageName}</span>
                              {own && <Badge variant="default" className="text-[10px]">This alert</Badge>}
                            </div>
                            <div className="text-muted-foreground">{pkg.ecosystem}</div>
                            {own && alert && pkg.packageName !== alert.packageName && (
                              <div className="text-muted-foreground">source package of {alert.packageName}</div>
                            )}
                          </td>
                          <td className="px-3 py-2 font-mono text-muted-foreground">{range}</td>
                          <td className="px-3 py-2 font-mono text-muted-foreground">
                            {pkg.fixedVersion ?? "No fix"}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* Specific Versions */}
          {(() => {
            // With an alert, only the versions of its own entry: the record merges every release
            // (Debian 12, 13, 14), and the alert's own version is the one it was matched on.
            const own = ownVersions(osv.rawData?.affected, alert ? { ...alert } : null)
            const versions = own
              ? own.versions
              : [...new Set((osv.rawData?.affected ?? []).flatMap(a => a.versions ?? []))]
            if (versions.length === 0 && !own) return null
            const ownEntry = own ? osv.affectedPackages.find((p) => isOwnEntry(p, alert)) : undefined
            const allVersions = !!ownEntry && osvRangeLabel(ownEntry).startsWith("All versions")
            return (
              <section className="space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  Specific Affected Versions ({versions.length})
                  {own && alert && <span className="ml-2 font-normal normal-case tracking-normal">{alert.ecosystem} / {alert.packageName}</span>}
                </h3>
                {versions.length > 0 && (
                  <div className="max-h-32 overflow-y-auto rounded-md border p-2 grid grid-cols-3 gap-1">
                    {versions.map((v) => (
                      <span key={v} className={`font-mono text-xs ${own?.hasOwnVersion && v === alert?.version ? "text-foreground font-medium bg-primary/10 rounded px-1" : "text-muted-foreground"}`}>
                        {v}
                        {own?.hasOwnVersion && v === alert?.version && <Badge variant="outline" className="ml-1 text-[10px]">Installed</Badge>}
                      </span>
                    ))}
                  </div>
                )}
                {own && !own.hasOwnVersion && (
                  <p className="text-xs text-muted-foreground">
                    {alert?.version ? `${alert.version} is not in this list; ` : ""}the match came from the range in Affected Packages above{allVersions ? ": every version is affected until a fix" : ""}.
                  </p>
                )}
              </section>
            )
          })()}

          {/* References */}
          {osv.rawData?.references && osv.rawData.references.length > 0 && (
            <section className="space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">References ({osv.rawData.references.length})</h3>
              <div className="max-h-64 overflow-y-auto rounded-md border divide-y">
                {osv.rawData.references.map((ref, i) => (
                  <div key={i} className="px-3 py-2 flex items-start gap-2">
                    <OsvRefBadge type={ref.type} />
                    <a
                      href={ref.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-xs text-primary hover:underline break-all"
                    >
                      {ref.url}
                    </a>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      ))}
    </div>
  )
}

/**
 * With the alert it is opened from, the advisories (and the rows of an advisory's Affected Products)
 * that are the alert's own are marked "This alert" and listed first: CVE-2024-6387 has nine advisories
 * and a Red Hat 9 alert cannot otherwise tell which is its own. See lib/advisory-own.ts.
 */
export function AdvisoryTab({ detail, loading, alert }: { detail: VulnDetail | null; loading: boolean; alert?: AdvisoryAlert | null }) {
  if (loading) return <DetailSkeleton />

  const ownFirst = <T,>(items: T[], isOwn: (item: T) => boolean) =>
    [...items].sort((a, b) => Number(isOwn(b)) - Number(isOwn(a)))
  const advisories = ownFirst(detail?.advisoryVulnerabilities ?? [], (adv) => isOwnAdvisory(adv, alert))
  if (advisories.length === 0) {
    return <p className="text-sm text-muted-foreground py-2">No Advisory data available.</p>
  }

  return (
    <div className="space-y-6 text-sm">
      {advisories.map((adv) => (
        <div key={adv.id} className="space-y-4">
          {/* Header */}
          <section className="space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Details</h3>
            <div className="space-y-2">
              <div className="flex items-center gap-2">
                <span className="w-28 text-muted-foreground shrink-0">Source</span>
                <Badge variant="outline" className="capitalize">{adv.source}</Badge>
              </div>
              <div className="flex items-center gap-2">
                <span className="w-28 text-muted-foreground shrink-0">Advisory ID</span>
                <span className="font-mono text-xs">{adv.externalId}</span>
                {isOwnAdvisory(adv, alert) && <Badge variant="default" className="text-[10px]">This alert</Badge>}
              </div>
              {adv.cveId && (
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">CVE</span>
                  <span className="font-mono text-xs">{adv.cveId}</span>
                </div>
              )}
              {adv.publishedAt && (
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Published</span>
                  <span>{new Date(adv.publishedAt).toLocaleDateString("en-US")}</span>
                </div>
              )}
              <div className="flex items-center gap-2">
                <span className="w-28 text-muted-foreground shrink-0">CVSS</span>
                <div className="flex items-center gap-2">
                  <CvssScore score={adv.cvssScore} severity={adv.severity} />
                  {adv.cvssVector && <CvssVectorTooltip vector={adv.cvssVector} />}
                </div>
              </div>
              {adv.severity && (
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Severity</span>
                  <span>{adv.severity}</span>
                </div>
              )}
              {getZabbixComponents(adv.rawData).length > 0 && (
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Component</span>
                  <div className="flex gap-1 flex-wrap">
                    {getZabbixComponents(adv.rawData).map((c) => (
                      <Badge key={c} variant="outline" className="text-xs">{c}</Badge>
                    ))}
                  </div>
                </div>
              )}
              {adv.summary && (
                <div className="flex gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Summary</span>
                  <span className="text-xs leading-relaxed">{adv.summary}</span>
                </div>
              )}
            </div>
          </section>

          {/* Description */}
          {adv.description && adv.description !== adv.summary && (
            <section className="space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Description</h3>
              <p className="text-xs leading-relaxed whitespace-pre-wrap">{adv.description}</p>
            </section>
          )}

          {/* Workaround */}
          {adv.workaround && (
            <section className="space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Workaround</h3>
              <BoxedText text={adv.workaround} />
            </section>
          )}

          {/* Solution */}
          {adv.solution && (
            <section className="space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Solution</h3>
              <BoxedText text={adv.solution} />
            </section>
          )}

          {/* Reference URL */}
          {adv.url && (
            <section className="space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Reference</h3>
              <a
                href={adv.url}
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs text-primary hover:underline break-all"
              >
                {adv.url}
              </a>
            </section>
          )}

          {/* Affected Products */}
          {adv.affectedProducts.length > 0 && (
            <section className="space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                Affected Products ({adv.affectedProducts.length})
              </h3>
              <div className="rounded-md border overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b bg-muted/50">
                      <th className="px-3 py-2 text-left font-medium">Vendor / Product</th>
                      <th className="px-3 py-2 text-left font-medium">Affected Versions</th>
                      <th className="px-3 py-2 text-left font-medium">Fixed</th>
                      <th className="px-3 py-2 text-left font-medium">Patch</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ownFirst(adv.affectedProducts, (p) => isOwnAdvisoryProduct(p, alert)).map((p, i) => (
                      <tr key={i} className="border-b last:border-0">
                        <td className="px-3 py-2">
                          <div className="flex items-center gap-1.5">
                            <span className="font-medium">{p.product}</span>
                            {isOwnAdvisoryProduct(p, alert) && <Badge variant="default" className="text-[10px]">This alert</Badge>}
                          </div>
                          <div className="text-muted-foreground">{p.vendor}</div>
                        </td>
                        <td className="px-3 py-2 font-mono text-muted-foreground">
                          {/* versionEnd is an exclusive upper bound ("fixed in X" means
                              affected versions are < X); lastAffected is inclusive. Mixing
                              up the two made a row read as e.g. "affected ≤ 1.2.3" next to
                              "Fixed: 1.2.3" — contradictory, since a version can't be both
                              affected and the fix at once. */}
                          {p.versionStart && p.versionEnd
                            ? `≥ ${p.versionStart}, < ${p.versionEnd}`
                            : p.versionStart && p.lastAffected
                            ? `${p.versionStart} – ${p.lastAffected}`
                            : p.versionStart
                            ? `≥ ${p.versionStart}`
                            : p.versionEnd
                            ? `< ${p.versionEnd}`
                            : p.lastAffected
                            ? `≤ ${p.lastAffected}`
                            : p.affectedVersions.length > 0
                            ? p.affectedVersions.join(", ")
                            // No bounds and no patch: the vendor says every version it
                            // ships is affected (e.g. a Red Hat VEX "unfixed" row), which
                            // is not the same as the range being unknown.
                            : p.patchAvailable === false
                            ? "All versions (no fix yet)"
                            : "n/a"}
                        </td>
                        <td className="px-3 py-2 font-mono text-muted-foreground">
                          {p.versionFixed ?? "n/a"}
                        </td>
                        <td className="px-3 py-2">
                          {p.patchAvailable === true
                            ? <Badge className="bg-green-600 text-white text-xs">Yes</Badge>
                            : p.patchAvailable === false
                            ? (
                              <span className="flex items-center gap-1.5 whitespace-nowrap">
                                <Badge variant="outline" className="text-xs">No</Badge>
                                {fixStatusLabel(p.fixStatus) && (
                                  <span className="text-muted-foreground" title={p.fixStatusDetail ?? undefined}>
                                    {fixStatusLabel(p.fixStatus)}
                                  </span>
                                )}
                              </span>
                            )
                            : <span className="text-muted-foreground">n/a</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* Copyright notices the record asks to be shown with it (Wordfence), last */}
          <CopyrightSection rawData={adv.rawData} />
        </div>
      ))}
    </div>
  )
}

const MAX_MODULES_SHOWN = 8

/**
 * The modules the vendor's CVE record scopes this CVE to (F5: ASM, APM, "All Modules"), as a
 * row for the Overview's Vulnerability section. The version cannot tell whether a device has the
 * module, so this is what to check it against. Nothing is rendered when the record names none,
 * which is most CVEs and every product that has no modules.
 */
export function AffectedModules({ detail }: { detail: VulnDetail | null }) {
  const products = cnaModules(detail?.cnaVulnerability?.rawAffected, detail?.cnaVulnerability?.cnaShortName)
  if (products.length === 0) return null

  return (
    <div className="flex gap-2">
      <span className="w-28 text-muted-foreground shrink-0 pt-0.5">Modules</span>
      <div className="space-y-1.5">
        {products.map((p) => {
          const shown = p.modules.slice(0, MAX_MODULES_SHOWN)
          return (
            <div key={p.product} className="flex flex-wrap items-center gap-1">
              {products.length > 1 && <span className="text-xs text-muted-foreground mr-1">{p.product}</span>}
              {p.all && <Badge variant="secondary">All modules</Badge>}
              {shown.map((m) => <Badge key={m} variant="outline">{m}</Badge>)}
              {p.modules.length > shown.length && (
                <span className="text-xs text-muted-foreground">+{p.modules.length - shown.length} more</span>
              )}
            </div>
          )
        })}
        <p className="text-xs text-muted-foreground">
          Named by the vendor. A device that does not run these modules may not be affected; check what it has enabled.
        </p>
      </div>
    </div>
  )
}

const SSVC_WORDS: Record<string, string> = { none: "None", poc: "PoC", active: "Active", yes: "Yes", no: "No", partial: "Partial", total: "Total" }

/** Whether the CVE Record carries CISA's SSVC assessment for this CVE. */
function hasSsvc(detail: VulnDetail | null): boolean {
  return !!(detail?.ssvcExploitation && detail.ssvcAutomatable && detail.ssvcTechnicalImpact)
}

/** Whether the CNA tab has anything to show: affected products, the CNA's own text, or CISA's SSVC. */
export function hasCnaData(detail: VulnDetail | null): boolean {
  return !!(detail?.cnaVulnerability || detail?.cnaWorkaround || detail?.cnaSolution || hasSsvc(detail))
}

/**
 * A block of text from a vendor or a CNA (a workaround, a solution), in a light box so that where
 * it starts and ends is clear when it is long, or when several follow each other.
 */
function TextBox({ children }: { children: React.ReactNode }) {
  return <div className="space-y-1.5 rounded-md border bg-muted/30 p-3">{children}</div>
}

function BoxedText({ text }: { text: string }) {
  return (
    <TextBox>
      <p className="text-xs leading-relaxed whitespace-pre-wrap">{text}</p>
    </TextBox>
  )
}

/**
 * The Overview's Workarounds section (lib/workarounds.ts), with where each came from. Nothing is
 * rendered when there is none.
 */
export function Workarounds({ detail, alert }: { detail: VulnDetail | null; alert: AdvisoryAlert | null }) {
  const workarounds = collectWorkarounds(detail, alert)
  if (workarounds.length === 0) return null

  return (
    <section className="space-y-3">
      <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Workarounds</h3>
      <div className="space-y-3">
        {workarounds.map((w) => (
          <TextBox key={w.text}>
            <div className="flex flex-wrap gap-1">
              {w.sources.map((s) => <Badge key={s} variant="outline">{s}</Badge>)}
            </div>
            <p className="text-xs leading-relaxed whitespace-pre-wrap">{w.text}</p>
          </TextBox>
        ))}
      </div>
    </section>
  )
}

export function CnaTab({ detail, loading }: { detail: VulnDetail | null; loading: boolean }) {
  if (loading) return <DetailSkeleton />

  const cna = detail?.cnaVulnerability
  const hasHotfixes = !!cna?.affectedProducts.some((p) => (p.hotfixes?.length ?? 0) > 0)
  if (!detail || !hasCnaData(detail)) {
    return <p className="text-sm text-muted-foreground py-2">No CNA data available.</p>
  }

  // A CVE with only the CNA's text has no cnaVulnerability: its CNA is the one that wrote the text.
  const cnaName = cna?.cnaShortName ?? detail.cnaProvider
  const cveId = cna?.cveId ?? detail.cveId

  return (
    <div className="space-y-6 text-sm">
      <section className="space-y-2">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Details</h3>
        <div className="space-y-2">
          {cnaName && (
            <div className="flex items-center gap-2">
              <span className="w-28 text-muted-foreground shrink-0">CNA</span>
              <Badge variant="outline">{cnaName}</Badge>
            </div>
          )}
          {cveId && (
            <div className="flex items-center gap-2">
              <span className="w-28 text-muted-foreground shrink-0">CVE</span>
              <span className="font-mono text-xs">{cveId}</span>
            </div>
          )}
          {cna?.datePublished && (
            <div className="flex items-center gap-2">
              <span className="w-28 text-muted-foreground shrink-0">Published</span>
              <span>{new Date(cna.datePublished).toLocaleDateString("en-US")}</span>
            </div>
          )}
          {cna?.dateUpdated && (
            <div className="flex items-center gap-2">
              <span className="w-28 text-muted-foreground shrink-0">Updated</span>
              <span>{new Date(cna.dateUpdated).toLocaleDateString("en-US")}</span>
            </div>
          )}
        </div>
      </section>

      {hasSsvc(detail) && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">CISA SSVC (Vulnrichment)</h3>
          <div className="space-y-2">
            {([
              ["Exploitation", detail.ssvcExploitation],
              ["Automatable", detail.ssvcAutomatable],
              ["Technical Impact", detail.ssvcTechnicalImpact],
            ] as const).map(([label, value]) => (
              <div key={label} className="flex items-center gap-2">
                <span className="w-28 text-muted-foreground shrink-0">{label}</span>
                {label === "Exploitation" && (value === "active" || value === "poc") ? (
                  <span className={`flex items-center gap-1 font-medium ${value === "active" ? "text-red-600" : "text-orange-600"}`}>
                    <FaTriangleExclamation className="h-3.5 w-3.5" />
                    {value === "active" ? "Active (exploitation observed)" : "PoC (public proof of concept)"}
                  </span>
                ) : (
                  <span>{SSVC_WORDS[value ?? ""] ?? value}</span>
                )}
              </div>
            ))}
            {detail.ssvcTimestamp && (
              <div className="flex items-center gap-2">
                <span className="w-28 text-muted-foreground shrink-0">Assessed</span>
                <span>{new Date(detail.ssvcTimestamp).toLocaleDateString("en-US")}</span>
              </div>
            )}
          </div>
        </section>
      )}

      {detail.cnaWorkaround && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Workaround</h3>
          <BoxedText text={detail.cnaWorkaround} />
        </section>
      )}

      {detail.cnaSolution && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Solution</h3>
          <BoxedText text={detail.cnaSolution} />
        </section>
      )}

      {cna && cna.affectedProducts.length > 0 && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            Affected Products ({cna.affectedProducts.length})
          </h3>
          <div className="rounded-md border overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b bg-muted/50">
                  <th className="px-3 py-2 text-left font-medium">Vendor / Product</th>
                  <th className="px-3 py-2 text-left font-medium">Affected Versions</th>
                  <th className="px-3 py-2 text-left font-medium">Fixed</th>
                  {hasHotfixes && <th className="px-3 py-2 text-left font-medium">Engineering Hotfix</th>}
                </tr>
              </thead>
              <tbody>
                {cna.affectedProducts.map((p, i) => (
                  <tr key={i} className="border-b last:border-0">
                    <td className="px-3 py-2">
                      <div className="font-medium">{p.product}</div>
                      {/* Free-form CNA product names collide across vendors, so the
                          vendor is what identifies which product actually matched. */}
                      <div className="text-muted-foreground">{p.vendor}</div>
                    </td>
                    <td className="px-3 py-2 font-mono text-muted-foreground">
                      {/* Same bound semantics the Advisory table uses: versionEnd is
                          exclusive, lastAffected inclusive. Most CNA rows for
                          appliances carry neither and list exact versions instead. */}
                      {p.versionStart && p.versionEnd
                        ? `≥ ${p.versionStart}, < ${p.versionEnd}`
                        : p.versionStart && p.lastAffected
                        ? `${p.versionStart} – ${p.lastAffected}`
                        : p.versionStart
                        ? `≥ ${p.versionStart}`
                        : p.versionEnd
                        ? `< ${p.versionEnd}`
                        : p.lastAffected
                        ? `≤ ${p.lastAffected}`
                        : p.affectedVersions.length > 0
                        ? p.affectedVersions.join(", ")
                        : "n/a"}
                    </td>
                    <td className="px-3 py-2 font-mono text-muted-foreground">
                      {/* An end heretix set on a range the CNA left open is not a fix. */}
                      {p.versionEnd && !p.noFix ? p.versionEnd : "n/a"}
                    </td>
                    {hasHotfixes && (
                      <td className="px-3 py-2 font-mono text-muted-foreground">
                        {/* The vendor's hotfix builds for this range, as it names them; the
                            release stays affected without one, so they are not the fix. */}
                        {p.hotfixes?.length ? p.hotfixes.map((h) => <div key={h}>{h}</div>) : "n/a"}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  )
}

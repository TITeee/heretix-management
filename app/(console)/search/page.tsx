"use client"

import { useState } from "react"
import { Input } from "@/components/ui/input"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Card, CardContent } from "@/components/ui/card"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs"
import { Search, ShieldAlert } from "lucide-react"
import { Tooltip, TooltipTrigger, TooltipContent, TooltipProvider } from "@/components/ui/tooltip"
import { SEVERITY_COLORS, getAlertSeverityTier, type SeverityTier } from "@/lib/severity"
import { VulnDetail, NvdTab, OsvTab, AdvisoryTab, CnaTab, hasCnaData } from "@/components/alerts/vuln-detail-tabs"
import { PackageNameInput } from "@/components/package-name-input"
import { CatalogPairs, CatalogPicker } from "@/components/catalog-picker"
import type { CatalogListing } from "@/lib/heretix-api"
import { uncheckedReasons } from "@/lib/no-data"
import { ADVISORY_VENDORS, FORTINET_PRODUCTS, advisoryVersionHint, getProductsByVendor, shortProductLabel, type AdvisoryVendor } from "@/lib/advisory-products"
import { distroPriorityLabel } from "@/lib/distro-priority"

type Vuln = {
  id: string
  externalId: string
  source: string
  sources: string[]
  severity: string | null
  cvssScore: number | null
  summary: string | null
  publishedAt: string | null
  isKev: boolean
  epssScore: number | null
  epssPercentile: number | null
  fixedVersion?: string | null
  distroPriority?: string | null
}

// Results rendered at first, and added by each "Show more": a Windows Server
// release can return thousands.
const RESULTS_PAGE = 100

const ECOSYSTEMS = [
  "Ubuntu:20.04:LTS",
  "Ubuntu:22.04:LTS",
  "Ubuntu:24.04:LTS",
  "Debian:11",
  "Debian:12",
  "AlmaLinux:8",
  "AlmaLinux:9",
  "Red Hat:8",
  "Red Hat:9",
  "Rocky:8",
  "Rocky:9",
  "oracle-linux",
  "Alpine:v3.18",
  "Alpine:v3.19",
  "Alpine:v3.20",
  "Alpine:v3.21",
  "PyPI",
  "npm",
  "Go",
  "Maven",
  "NuGet",
  "Packagist",
  "WordPress",
]

type SearchMode = "package" | "id" | "cpe" | "advisory"

const TIER_LABEL: Record<SeverityTier, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", na: "Unknown" }

// Tier from getAlertSeverityTier (the severity, the score only as a fallback),
// the same rule as an alert's badge: a CVSS v2 10.0 rated HIGH reads "High 10.0".
function SeverityBadge({ severity, score }: { severity: string | null; score: number | null }) {
  const tier = getAlertSeverityTier(severity, score)
  const label = tier === "na" ? TIER_LABEL.na : score ? `${TIER_LABEL[tier]} ${score.toFixed(1)}` : TIER_LABEL[tier]
  return (
    <Badge style={{ backgroundColor: SEVERITY_COLORS[tier] }} className={tier === "na" ? "text-neutral-900" : "text-white"}>
      {label}
    </Badge>
  )
}

export default function SearchPage() {
  const [mode, setMode] = useState<SearchMode>("package")
  const [pkg, setPkg] = useState("")
  const [version, setVersion] = useState("")
  const [ecosystem, setEcosystem] = useState("All")
  // A product picked from the catalog: searched by its name alone, in NVD and the CVE records, with no ecosystem.
  const [catalogEntry, setCatalogEntry] = useState<CatalogListing | null>(null)
  const [vulnId, setVulnId] = useState("")
  const [cpe, setCpe] = useState("")
  const [results, setResults] = useState<Vuln[] | null>(null)
  // The search stopped at its maximum: more matched than results holds.
  const [truncated, setTruncated] = useState(false)
  // Why heretix-api could not judge what was searched, when it could not.
  const [unchecked, setUnchecked] = useState<string[]>([])
  const [visibleCount, setVisibleCount] = useState(RESULTS_PAGE)
  // The ecosystem the results were searched in, which names whose rating distroPriority is.
  const [searchedEcosystem, setSearchedEcosystem] = useState<string | null>(null)
  const [cpeParsed, setCpeParsed] = useState<{ vendor: string; product: string; version: string | null } | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState("")
  const [advisoryVendor, setAdvisoryVendor] = useState<AdvisoryVendor>("fortinet")
  const [advisoryProduct, setAdvisoryProduct] = useState(FORTINET_PRODUCTS[0])
  const [advisoryVersion, setAdvisoryVersion] = useState("")
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [detailData, setDetailData] = useState<VulnDetail | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)

  function pickCatalogEntry(entry: CatalogListing | null) {
    setCatalogEntry(entry)
    setPkg(entry ? entry.name : "")
    setEcosystem("All")
    setResults(null)
  }

  async function handleCardClick(externalId: string) {
    setSelectedId(externalId)
    setDetailData(null)
    setDetailLoading(true)
    const res = await fetch(`/api/search?id=${encodeURIComponent(externalId)}`)
    const data = await res.json()
    setDetailData(data.results?.[0] ?? null)
    setDetailLoading(false)
  }

  async function handleSearch(e: { preventDefault(): void }) {
    e.preventDefault()
    setError("")
    setCpeParsed(null)
    setLoading(true)
    try {
      let q: URLSearchParams
      if (mode === "id") {
        if (!vulnId.trim()) return
        q = new URLSearchParams({ id: vulnId.trim() })
      } else if (mode === "cpe") {
        const cpeTrimmed = cpe.trim()
        if (!cpeTrimmed) return
        const cpeParts = cpeTrimmed.split(":")
        if (
          !cpeTrimmed.startsWith("cpe:2.3:") ||
          cpeParts.length < 5 ||
          !cpeParts[3] || ["*", "-"].includes(cpeParts[3]) ||
          !cpeParts[4] || ["*", "-"].includes(cpeParts[4])
        ) {
          setError("Invalid CPE format. Required: cpe:2.3:<part>:<vendor>:<product>[:<version>...]")
          return
        }
        q = new URLSearchParams({ cpe: cpeTrimmed })
      } else if (mode === "advisory") {
        if (!advisoryProduct) return
        q = new URLSearchParams({ package: advisoryProduct, ecosystem: "advisory" })
        if (advisoryVersion.trim()) q.set("version", advisoryVersion.trim())
      } else {
        if (!pkg) return
        q = new URLSearchParams({ package: pkg })
        if (version) q.set("version", version)
        if (ecosystem && ecosystem !== "All") q.set("ecosystem", ecosystem)
      }
      const res = await fetch(`/api/search?${q}`)
      if (!res.ok) throw new Error(`Error ${res.status}`)
      const data = await res.json()
      const raw: Vuln[] = data.results ?? []
      const seen = new Set<string>()
      const deduped = raw.filter(v => !seen.has(v.id) && seen.add(v.id))
      deduped.sort((a, b) => {
        if (!a.publishedAt && !b.publishedAt) return 0
        if (!a.publishedAt) return 1
        if (!b.publishedAt) return -1
        return new Date(b.publishedAt).getTime() - new Date(a.publishedAt).getTime()
      })
      setResults(deduped)
      setTruncated(data.truncated === true)
      setUnchecked(uncheckedReasons(data.coverage))
      setVisibleCount(RESULTS_PAGE)
      setSearchedEcosystem(mode === "advisory" ? "advisory" : mode === "package" && ecosystem !== "All" ? ecosystem : null)
      if (data.parsed) setCpeParsed(data.parsed)
    } catch (err) {
      setError(err instanceof Error ? err.message : "Search failed")
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-6 max-w-3xl">
      <h1 className="text-2xl font-bold">Vulnerability Search</h1>
      <p className="text-sm text-muted-foreground -mt-4">
        Directly queries the heretix-api vulnerability database, independent of your asset
        inventory. Any CVE can be looked up regardless of what assets you have.
        Useful for identifying the exact package name and ecosystem when manually adding
        packages to an asset.
      </p>

      {/* Mode toggle */}
      <div className="flex gap-1 rounded-lg border p-1 w-fit">
        <TooltipProvider>
          <Tooltip>
            <TooltipTrigger render={
              <button
                type="button"
                onClick={() => { setMode("package"); setResults(null); setError("") }}
                className={`rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
                  mode === "package"
                    ? "bg-primary text-primary-foreground"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                Package
              </button>
            } />
            <TooltipContent side="bottom" className="flex flex-col items-start gap-1.5 max-w-xs text-left">
              <p>Search vulnerabilities by package name, version, and ecosystem.</p>
              <p className="opacity-80">
                Ecosystem &ldquo;All&rdquo; searches across all supported databases without
                filtering by distribution or language registry.
                Specifying an ecosystem narrows results to that platform only.
              </p>
              <p className="opacity-80">
                For general software outside an ecosystem, the name is NVD&apos;s CPE
                product id, not the common name (e.g. &ldquo;http_server&rdquo;, not
                &ldquo;Apache HTTP Server&rdquo;) — some entries have none and won&apos;t
                appear here.
              </p>
              <p className="opacity-80">
                Pick a product from the catalog to search by its exact vendor and
                product, so one vendor&apos;s results are not mixed with another&apos;s.
              </p>
            </TooltipContent>
          </Tooltip>
        </TooltipProvider>
        <TooltipProvider>
          <Tooltip>
            <TooltipTrigger render={
              <button
                type="button"
                onClick={() => { setMode("id"); setResults(null); setError("") }}
                className={`rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
                  mode === "id"
                    ? "bg-primary text-primary-foreground"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                CVE / OSV ID
              </button>
            } />
            <TooltipContent side="bottom" className="flex flex-col items-start gap-1.5 max-w-xs text-left">
              <p>Search by exact vulnerability ID.</p>
              <p className="opacity-80">
                Supports CVE IDs (e.g. CVE-2021-44228) and
                GHSA IDs (e.g. GHSA-67hx-6x53-jw92).
              </p>
            </TooltipContent>
          </Tooltip>
        </TooltipProvider>
        <TooltipProvider>
          <Tooltip>
            <TooltipTrigger render={
              <button
                type="button"
                onClick={() => { setMode("cpe"); setResults(null); setError("") }}
                className={`rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
                  mode === "cpe"
                    ? "bg-primary text-primary-foreground"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                CPE
              </button>
            } />
            <TooltipContent side="bottom" className="flex flex-col items-start gap-1.5 max-w-xs text-left">
              <p>Search by CPE 2.3 string (vendor + product).</p>
              <p className="opacity-80">
                Useful for products not covered by package ecosystems.
                Format: cpe:2.3:&lt;part&gt;:&lt;vendor&gt;:&lt;product&gt;[:version]
              </p>
            </TooltipContent>
          </Tooltip>
        </TooltipProvider>
        <TooltipProvider>
          <Tooltip>
            <TooltipTrigger render={
              <button
                type="button"
                onClick={() => { setMode("advisory"); setResults(null); setError("") }}
                className={`rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
                  mode === "advisory"
                    ? "bg-primary text-primary-foreground"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                Advisory
              </button>
            } />
            <TooltipContent side="bottom" className="flex flex-col items-start gap-1.5 max-w-xs text-left">
              <p>Search by vendor advisory.</p>
              <p className="opacity-80">
                Supports Fortinet and Palo Alto Networks products.
                Select the vendor, product, and version to find known vulnerabilities.
              </p>
            </TooltipContent>
          </Tooltip>
        </TooltipProvider>
      </div>

      <form onSubmit={handleSearch} className="flex gap-2 flex-wrap">
        {mode === "package" ? (
          <>
            <CatalogPicker compact value={catalogEntry} onChange={pickCatalogEntry} />
            {!catalogEntry && (
              <PackageNameInput
                value={pkg}
                onChange={setPkg}
                ecosystem={ecosystem !== "All" ? ecosystem : undefined}
                placeholder="Package name (e.g. curl)"
                className="w-48"
                required
              />
            )}
            <Input
              placeholder={catalogEntry ? `Version (optional, e.g. ${catalogEntry.versionHint})` : "Version (optional)"}
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              className={catalogEntry ? "w-48" : "w-36"}
            />
            {!catalogEntry && (
            <Select value={ecosystem} onValueChange={(v) => setEcosystem(v ?? "All")}>
              <SelectTrigger className="w-40">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="All">All</SelectItem>
                {ECOSYSTEMS.map((e) => (
                  <SelectItem key={e} value={e}>{e}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            )}
          </>
        ) : mode === "cpe" ? (
          <Input
            placeholder="e.g. cpe:2.3:a:microsoft:windows_10:21h2"
            value={cpe}
            onChange={(e) => setCpe(e.target.value)}
            className="w-96"
            required
          />
        ) : mode === "advisory" ? (
          <>
            <Select
              value={advisoryVendor}
              onValueChange={(v) => {
                const next = v as AdvisoryVendor
                setAdvisoryVendor(next)
                setAdvisoryProduct(getProductsByVendor(next)[0])
                setResults(null)
              }}
            >
              <SelectTrigger className="min-w-44">
                <SelectValue>{ADVISORY_VENDORS.find((v) => v.value === advisoryVendor)?.label}</SelectValue>
              </SelectTrigger>
              <SelectContent>
                {ADVISORY_VENDORS.map((v) => (
                  <SelectItem key={v.value} value={v.value}>{v.label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select
              value={advisoryProduct}
              onValueChange={(v) => { setAdvisoryProduct(v ?? advisoryProduct); setResults(null) }}
            >
              <SelectTrigger className="w-80" title={advisoryProduct}>
                <SelectValue>{(v: string) => shortProductLabel(v)}</SelectValue>
              </SelectTrigger>
              <SelectContent className="w-auto min-w-(--anchor-width)">
                {getProductsByVendor(advisoryVendor).map((p) => (
                  <SelectItem key={p} value={p}>{p}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Input
              placeholder={advisoryVersionHint(advisoryVendor, advisoryProduct) ? `Version, e.g. ${advisoryVersionHint(advisoryVendor, advisoryProduct)!.example}` : "Version (optional)"}
              title={advisoryVersionHint(advisoryVendor, advisoryProduct)?.help}
              value={advisoryVersion}
              onChange={(e) => setAdvisoryVersion(e.target.value)}
              className={advisoryVersionHint(advisoryVendor, advisoryProduct) ? "w-56" : "w-40"}
            />
          </>
        ) : (
          <Input
            placeholder="e.g. CVE-2021-44228 or GHSA-67hx-6x53-jw92"
            value={vulnId}
            onChange={(e) => setVulnId(e.target.value)}
            className="w-80"
            required
          />
        )}
        <Button type="submit" disabled={loading}>
          <Search className="mr-1 h-4 w-4" />
          {loading ? "Searching..." : "Search"}
        </Button>
      </form>

      {mode === "package" && catalogEntry && <CatalogPairs entry={catalogEntry} className="space-y-0.5" />}

      {error && <p className="text-sm text-destructive">{error}</p>}

      {results !== null && (
        <div className="space-y-3">
          {cpeParsed && (
            <p className="text-sm text-muted-foreground">
              vendor: <span className="font-mono">{cpeParsed.vendor}</span> / product: <span className="font-mono">{cpeParsed.product}</span>
              {cpeParsed.version && <> / version: <span className="font-mono">{cpeParsed.version}</span></>}
            </p>
          )}
          <p className="text-sm text-muted-foreground">
            {truncated
              ? `More than ${results.length.toLocaleString()} results; showing ${results.length.toLocaleString()}. Enter a version to narrow the search.`
              : `${results.length.toLocaleString()} result(s)`}
          </p>
          {unchecked.length > 0 && (
            <div className="rounded-lg border border-amber-400 bg-amber-50 p-4 text-sm dark:border-amber-700 dark:bg-amber-950/40">
              <p className="font-medium text-amber-900 dark:text-amber-200">Could not be checked</p>
              {unchecked.map((reason) => (
                <p key={reason} className="mt-1 text-xs text-amber-900/80 dark:text-amber-200/80">{reason}</p>
              ))}
            </div>
          )}
          {results.length === 0 ? (
            unchecked.length === 0 && <p className="text-sm">No vulnerabilities found.</p>
          ) : (
            results.slice(0, visibleCount).map((v) => (
              <Card key={v.id ?? v.externalId ?? vulnId} className="cursor-pointer hover:bg-accent/50 transition-colors" onClick={() => handleCardClick(v.externalId ?? vulnId.trim())}>
                <CardContent className="pt-4 space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      {v.isKev && (
                        <span title="CISA Known Exploited Vulnerability">
                          <ShieldAlert className="h-4 w-4 text-red-600 shrink-0" />
                        </span>
                      )}
                      <span className="font-mono font-medium text-sm">{v.externalId}</span>
                      {(v.sources?.length ? v.sources : [v.source]).map((s) => (
                        <Badge key={s} variant="outline" className="text-xs">{s.toUpperCase()}</Badge>
                      ))}
                    </div>
                    <SeverityBadge severity={v.severity} score={v.cvssScore} />
                  </div>
                  {v.summary && (
                    <p className="text-sm text-muted-foreground">{v.summary}</p>
                  )}
                  <div className="flex gap-4 text-xs text-muted-foreground">
                    {v.publishedAt && (
                      <span suppressHydrationWarning>Published: {new Date(v.publishedAt).toLocaleDateString()}</span>
                    )}
                    {v.epssScore != null && (
                      <span>EPSS: {v.epssScore.toFixed(3)} ({(v.epssPercentile! * 100).toFixed(0)}th pct)</span>
                    )}
                    {v.fixedVersion && <span>Fixed in: <span className="font-mono">{v.fixedVersion}</span></span>}
                    {v.distroPriority && (
                      <span>{searchedEcosystem ? distroPriorityLabel(searchedEcosystem, v.distroPriority) : `Rating: ${v.distroPriority}`}</span>
                    )}
                  </div>
                </CardContent>
              </Card>
            ))
          )}
          {results.length > visibleCount && (
            <Button variant="outline" className="w-full" onClick={() => setVisibleCount((n) => n + RESULTS_PAGE)}>
              {`Show more (${(results.length - visibleCount).toLocaleString()} left)`}
            </Button>
          )}
        </div>
      )}

      <Sheet open={!!selectedId} onOpenChange={(open) => { if (!open) setSelectedId(null) }}>
        <SheetContent side="right" className="w-full sm:max-w-3xl overflow-y-auto p-6">
          <SheetHeader>
            <SheetTitle className="font-mono text-sm">{selectedId}</SheetTitle>
          </SheetHeader>
          <Tabs defaultValue="nvd" className="mt-4">
            <TabsList>
              <TabsTrigger value="nvd">NVD</TabsTrigger>
              {(detailData?.osvVulnerabilities?.length ?? 0) > 0 && (
                <TabsTrigger value="osv">OSV</TabsTrigger>
              )}
              {(detailData?.advisoryVulnerabilities?.length ?? 0) > 0 && (
                <TabsTrigger value="advisory">Advisory</TabsTrigger>
              )}
              {hasCnaData(detailData) && (
                <TabsTrigger value="cna">CNA</TabsTrigger>
              )}
            </TabsList>
            <TabsContent value="nvd" className="mt-4">
              <NvdTab detail={detailData} loading={detailLoading} />
            </TabsContent>
            <TabsContent value="osv" className="mt-4">
              <OsvTab detail={detailData} loading={detailLoading} />
            </TabsContent>
            <TabsContent value="advisory" className="mt-4">
              <AdvisoryTab detail={detailData} loading={detailLoading} />
            </TabsContent>
            <TabsContent value="cna" className="mt-4">
              <CnaTab detail={detailData} loading={detailLoading} />
            </TabsContent>
          </Tabs>
        </SheetContent>
      </Sheet>
    </div>
  )
}

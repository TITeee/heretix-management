"use client"

import { useState } from "react"
import { useRouter } from "next/navigation"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
  DialogClose,
} from "@/components/ui/dialog"
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Tooltip, TooltipTrigger, TooltipContent, TooltipProvider } from "@/components/ui/tooltip"
import { HelpCircle } from "lucide-react"
import { ADVISORY_VENDORS, advisoryVersionHint, getProductsByVendor, type AdvisoryVendor } from "@/lib/advisory-products"
import { PackageNameInput } from "@/components/package-name-input"
import { CatalogPicker } from "@/components/catalog-picker"
import type { CatalogListing } from "@/lib/heretix-api"
import { uncheckedReasons } from "@/lib/no-data"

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
  "npm",
  "PyPI",
  "Go",
  "Maven",
  "NuGet",
  "Packagist",
  "WordPress",
  "Other",
]

export function AddPackageDialog({ assetId }: { assetId: string }) {
  const router = useRouter()
  const [open, setOpen] = useState(false)

  // General tab state
  const [genName, setGenName] = useState("")
  const [genVersion, setGenVersion] = useState("")
  const [genEcosystemSelect, setGenEcosystemSelect] = useState("")
  // A product picked from the catalog: its name is stored as the package name, with no ecosystem.
  const [catalogEntry, setCatalogEntry] = useState<CatalogListing | null>(null)

  // Advisory tab state
  const [vendor, setVendor] = useState<AdvisoryVendor>("fortinet")
  const [product, setProduct] = useState(getProductsByVendor("fortinet")[0])
  const [advVersion, setAdvVersion] = useState("")
  const [vulnCount, setVulnCount] = useState<number | "error" | null>(null)
  // The search stopped at its maximum, so vulnCount is a lower bound.
  const [vulnCountMore, setVulnCountMore] = useState(false)
  // Why heretix-api could not judge the version, when it could not.
  const [unchecked, setUnchecked] = useState<string[]>([])
  const [searching, setSearching] = useState(false)

  // CPE tab state
  const [cpeProduct, setCpeProduct] = useState("")
  const [cpeVersion, setCpeVersion] = useState("")
  const [cpeString, setCpeString] = useState("")

  // heretix-api did not answer the catalog or the name suggestions.
  const [suggestionsDown, setSuggestionsDown] = useState(false)

  const [loading, setLoading] = useState(false)
  const [error, setError] = useState("")

  const genEcosystem = genEcosystemSelect === "Other" ? "" : genEcosystemSelect

  function pickCatalogEntry(entry: CatalogListing | null) {
    setCatalogEntry(entry)
    // A catalog name is searched in NVD and the CVE records only, so there is no ecosystem to choose.
    setGenName(entry ? entry.name : "")
    setGenEcosystemSelect(entry ? "Other" : "")
  }

  function handleOpen() {
    setGenName(""); setGenVersion(""); setGenEcosystemSelect(""); setCatalogEntry(null)
    setVendor("fortinet"); setProduct(getProductsByVendor("fortinet")[0]); setAdvVersion("")
    setVulnCount(null)
    setCpeProduct(""); setCpeVersion(""); setCpeString("")
    setError(""); setSuggestionsDown(false)
    setOpen(true)
  }

  async function handleVulnSearch() {
    if (!product || !advVersion) return
    setSearching(true)
    setVulnCount(null)
    try {
      const q = new URLSearchParams({ package: product, version: advVersion, ecosystem: "advisory" })
      const res = await fetch(`/api/search?${q}`)
      if (!res.ok) { setVulnCount("error"); return }
      const data = await res.json()
      const results: unknown[] = data.results ?? []
      const seen = new Set<string>()
      setVulnCountMore(data.truncated === true)
      setUnchecked(uncheckedReasons(data.coverage))
      setVulnCount(results.filter((v: unknown) => {
        const id = (v as { id: string }).id
        return !seen.has(id) && seen.add(id)
      }).length)
    } catch {
      setVulnCount("error")
    } finally {
      setSearching(false)
    }
  }

  // The scan that follows runs in the background; the page says so and updates when it is done.
  function added(body: { scan?: { paused?: boolean } } | null) {
    setOpen(false)
    if (body?.scan?.paused) {
      toast.warning("Package added, but not scanned: automatic scans are paused. Run Scan checks it now.")
    } else {
      toast.success("Package added. The asset is being scanned.", { style: { background: "#0d9488", color: "#fff", border: "none" } })
    }
    router.refresh()
  }

  async function handleAddGeneral() {
    if (!genName || !genVersion || !genEcosystemSelect) return
    setLoading(true); setError("")
    try {
      const res = await fetch(`/api/assets/${assetId}/packages`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: genName, version: genVersion, ecosystem: genEcosystem, source: "manual" }),
      })
      if (!res.ok) {
        const data = await res.json()
        setError(data.error ?? "Failed to add package.")
        return
      }
      added(await res.json().catch(() => null))
    } catch {
      setError("An unexpected error occurred.")
    } finally {
      setLoading(false)
    }
  }

  async function handleAddAdvisory() {
    if (!product || !advVersion) return
    setLoading(true); setError("")
    try {
      const res = await fetch(`/api/assets/${assetId}/packages`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: product, version: advVersion, ecosystem: "advisory", source: "manual" }),
      })
      if (!res.ok) {
        const data = await res.json()
        setError(data.error ?? "Failed to add package.")
        return
      }
      added(await res.json().catch(() => null))
    } catch {
      setError("An unexpected error occurred.")
    } finally {
      setLoading(false)
    }
  }

  async function handleAddCpe() {
    if (!cpeProduct || !cpeVersion || !cpeString) return
    setLoading(true); setError("")
    try {
      const res = await fetch(`/api/assets/${assetId}/packages`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: cpeProduct, version: cpeVersion, cpe: cpeString, ecosystem: "", source: "manual" }),
      })
      if (!res.ok) {
        const data = await res.json()
        setError(data.error ?? "Failed to add package.")
        return
      }
      added(await res.json().catch(() => null))
    } catch {
      setError("An unexpected error occurred.")
    } finally {
      setLoading(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <Button size="sm" onClick={handleOpen}>Add Package</Button>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Add Package</DialogTitle>
        </DialogHeader>
        <Tabs defaultValue="general">
          <TabsList className="w-full">
            <TabsTrigger value="general" className="flex-1">General</TabsTrigger>
            <TabsTrigger value="advisory" className="flex-1">Advisory</TabsTrigger>
            <TabsTrigger value="cpe" className="flex-1">CPE</TabsTrigger>
          </TabsList>

          <TabsContent value="general" className="space-y-4 pt-4">
            <CatalogPicker value={catalogEntry} onChange={pickCatalogEntry} onUnavailable={setSuggestionsDown} hint="Or type the package name below." />
            {!catalogEntry && (
            <div className="space-y-2">
              <label className="text-sm font-medium">Package Name <span className="text-destructive">*</span></label>
              {/* Suggestions come from the vulnerability data itself, so the name
                  stored here is one that can actually match. It matters most for
                  appliances registered with Ecosystem "Other": those are matched
                  against CNA product names by exact string, where a model number
                  typed from memory ("BR-6208AC") silently finds nothing. */}
              <PackageNameInput
                value={genName}
                onChange={setGenName}
                ecosystem={genEcosystem || undefined}
                placeholder="e.g. nginx"
                onUnavailable={setSuggestionsDown}
              />
              {/* A name that matches nothing adds fine and finds nothing, so a missing list has to be said. */}
              {suggestionsDown && (
                <p className="text-xs text-amber-700 dark:text-amber-400">
                  Suggestions are not available: heretix-api could not be reached or refused the API key. Check Settings.
                </p>
              )}
            </div>
            )}
            <div className="space-y-2">
              <label className="text-sm font-medium">Version <span className="text-destructive">*</span></label>
              <Input placeholder={`e.g. ${catalogEntry?.versionHint ?? "1.24.0"}`} value={genVersion} onChange={(e) => setGenVersion(e.target.value)} />
            </div>
            {!catalogEntry && (
            <div className="space-y-2">
              <div className="flex items-center gap-1">
                <label className="text-sm font-medium">Ecosystem <span className="text-destructive">*</span></label>
                <TooltipProvider>
                  <Tooltip>
                    <TooltipTrigger render={
                      <button type="button" className="text-muted-foreground hover:text-foreground transition-colors">
                        <HelpCircle className="h-3.5 w-3.5" />
                      </button>
                    } />
                    <TooltipContent side="right" className="flex flex-col items-start gap-2 w-72 max-w-none p-3 text-left">
                      <p className="font-medium">About Ecosystem</p>
                      <p className="opacity-80 leading-relaxed">
                        Specifies the package ecosystem used for OSV-based vulnerability matching.
                        Select the Linux distribution or language registry that this package belongs to.
                      </p>
                      <div className="border-t border-background/20 pt-2 flex flex-col gap-1">
                        <p className="font-medium">Other</p>
                        <p className="opacity-80 leading-relaxed">
                          Ecosystem is stored as empty. OSV ecosystem matching is skipped.
                          Vulnerability detection relies on CPE-based lookup, vendor advisories,
                          and the affected products CNAs declare in the CVE Record — which is
                          what covers network and firewall appliances.
                          Use this for packages not covered by the listed ecosystems.
                        </p>
                      </div>
                    </TooltipContent>
                  </Tooltip>
                </TooltipProvider>
              </div>
              <Select value={genEcosystemSelect} onValueChange={(v) => setGenEcosystemSelect(v ?? "")}>
                <SelectTrigger><SelectValue placeholder="Select ecosystem" /></SelectTrigger>
                <SelectContent>
                  {ECOSYSTEMS.map((eco) => (
                    <SelectItem key={eco} value={eco}>{eco}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {genEcosystemSelect === "Other" && (
                <p className="text-xs text-muted-foreground">
                  No ecosystem. Vulnerability matching via CPE / advisory only.
                </p>
              )}
            </div>
            )}
            {error && <p className="text-sm text-destructive">{error}</p>}
            <DialogFooter>
              <DialogClose render={<Button variant="outline" />}>Cancel</DialogClose>
              <Button onClick={handleAddGeneral} disabled={loading || !genName || !genVersion || !genEcosystemSelect}>
                {loading ? "Adding..." : "Add Package"}
              </Button>
            </DialogFooter>
          </TabsContent>

          <TabsContent value="advisory" className="space-y-4 pt-4">
            <div className="space-y-2">
              <label className="text-sm font-medium">Vendor <span className="text-destructive">*</span></label>
              <Select value={vendor} onValueChange={(v) => {
                const next = v as AdvisoryVendor
                setVendor(next)
                setProduct(getProductsByVendor(next)[0])
                setVulnCount(null)
              }}>
                <SelectTrigger className="w-full">
                  <SelectValue>{ADVISORY_VENDORS.find((v) => v.value === vendor)?.label}</SelectValue>
                </SelectTrigger>
                <SelectContent>
                  {ADVISORY_VENDORS.map((v) => (
                    <SelectItem key={v.value} value={v.value}>{v.label}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <label className="text-sm font-medium">Product <span className="text-destructive">*</span></label>
              <Select value={product} onValueChange={(v) => { setProduct(v ?? product); setVulnCount(null) }}>
                <SelectTrigger className="w-full"><SelectValue /></SelectTrigger>
                <SelectContent className="w-auto min-w-(--anchor-width)">
                  {getProductsByVendor(vendor).map((p) => (
                    <SelectItem key={p} value={p}>{p}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <label className="text-sm font-medium">Version <span className="text-destructive">*</span></label>
              <Input placeholder={`e.g. ${advisoryVersionHint(vendor, product)?.example ?? "7.4.3"}`} value={advVersion} onChange={(e) => { setAdvVersion(e.target.value); setVulnCount(null) }} />
              {advisoryVersionHint(vendor, product) && (
                <p className="text-xs text-muted-foreground">{advisoryVersionHint(vendor, product)!.help}</p>
              )}
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
            <DialogFooter className="flex-col items-stretch gap-2 sm:flex-col">
              <div className="flex items-center gap-2">
                <DialogClose render={<Button variant="outline" />}>Cancel</DialogClose>
                <Button onClick={handleAddAdvisory} disabled={loading || !product || !advVersion}>
                  {loading ? "Adding..." : "Add Package"}
                </Button>
                <Button
                  variant="secondary"
                  onClick={handleVulnSearch}
                  disabled={searching || !product || !advVersion}
                  className="ml-auto"
                >
                  {searching ? "Searching..." : "Search Vulnerabilities"}
                </Button>
              </div>
              {vulnCount !== null && (
                <p className={`text-sm font-medium ${vulnCount === "error" ? "text-destructive" : unchecked.length > 0 ? "text-amber-700 dark:text-amber-400" : "text-green-600"}`}>
                  {vulnCount === "error"
                    ? "Could not connect to API. Check Settings."
                    : vulnCount > 0
                      ? `${vulnCount}${vulnCountMore ? "+" : ""} vulnerabilit${vulnCount === 1 && !vulnCountMore ? "y" : "ies"} found`
                      : unchecked.length > 0
                        ? "Could not be checked"
                        : "No vulnerabilities found"}
                </p>
              )}
              {vulnCount !== null && vulnCount !== "error" && unchecked.map((reason) => (
                <p key={reason} className="text-xs text-muted-foreground">{reason}</p>
              ))}
            </DialogFooter>
          </TabsContent>
          <TabsContent value="cpe" className="space-y-4 pt-4">
            <div className="space-y-2">
              <label className="text-sm font-medium">Product <span className="text-destructive">*</span></label>
              <Input placeholder="e.g. FortiOS" value={cpeProduct} onChange={(e) => setCpeProduct(e.target.value)} />
            </div>
            <div className="space-y-2">
              <label className="text-sm font-medium">Version <span className="text-destructive">*</span></label>
              <Input placeholder="e.g. 7.4.3" value={cpeVersion} onChange={(e) => setCpeVersion(e.target.value)} />
            </div>
            <div className="space-y-2">
              <label className="text-sm font-medium">CPE <span className="text-destructive">*</span></label>
              <Input
                placeholder="cpe:2.3:a:fortinet:fortios:7.4.3:*:*:*:*:*:*:*"
                value={cpeString}
                onChange={(e) => setCpeString(e.target.value)}
              />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
            <DialogFooter>
              <DialogClose render={<Button variant="outline" />}>Cancel</DialogClose>
              <Button onClick={handleAddCpe} disabled={loading || !cpeProduct || !cpeVersion || !cpeString}>
                {loading ? "Adding..." : "Add Package"}
              </Button>
            </DialogFooter>
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  )
}

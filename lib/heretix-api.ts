import { prisma } from "@/lib/db"
import { fetchNoRedirect } from "@/lib/fetch-no-redirect"

/** heretix-api's address when Settings has none. */
export function envHeretixApiUrl(): string {
  return process.env.HERETIX_API_URL || "http://localhost:5000"
}

// An empty value in Settings is not set: the environment's counts then.
export async function getHeretixApiUrl(): Promise<string> {
  const setting = await prisma.setting.findUnique({ where: { key: "HERETIX_API_URL" } })
  return setting?.value || envHeretixApiUrl()
}

export async function getHeretixApiKey(): Promise<string | null> {
  const setting = await prisma.setting.findUnique({ where: { key: "HERETIX_API_KEY" } })
  return setting?.value || process.env.HERETIX_API_KEY || null
}

async function apiHeaders(): Promise<Record<string, string>> {
  const key = await getHeretixApiKey()
  const headers: Record<string, string> = { "Content-Type": "application/json" }
  if (key) headers["x-api-key"] = key
  return headers
}

export type VulnSearchResult = {
  id: string
  externalId: string
  source: string
  sources: string[]
  severity: string | null
  cvssScore: number | null
  cvssVector: string | null
  summary: string | null
  publishedAt: string | null
  approximateMatch: boolean
  isKev: boolean
  epssScore: number | null
  epssPercentile: number | null
  /**
   * The day CISA added the CVE to KEV, and CISA's SSVC answers about it ("yes" / "no",
   * "partial" / "total"); null when CISA has none. Optional: older heretix-api omits them.
   */
  kevDateAdded?: string | null
  ssvcAutomatable?: string | null
  ssvcTechnicalImpact?: string | null
  fixedVersion: string | null
  /**
   * The distro's own rating of this CVE for the matched package, verbatim
   * (Ubuntu priority, Debian urgency, Red Hat impact); null when the match
   * came from a source without one. Per package match, unlike severity,
   * which is the CVE-wide rating. Optional: older heretix-api omits it.
   */
  distroPriority?: string | null
  /**
   * Why the matched package has no fix (affected / deferred / will_not_fix /
   * out_of_support / under_investigation; the set may grow, and an unknown
   * value means "affected"), and the source's own wording behind it. null
   * when the matching source doesn't track fix status. Optional: older
   * heretix-api omits both.
   */
  fixStatus?: string | null
  fixStatusDetail?: string | null
  /**
   * Every id this finding is reachable by, including externalId. externalId is
   * the *preferred* id and changes when a CVE is assigned to something that only
   * had a vendor or OSV id before; the others stay put, so they are what lets an
   * alert raised under the old id be recognised as the same finding.
   *
   * Optional: an older heretix-api that predates this field simply omits it.
   */
  aliases?: string[]
  /**
   * Windows Server only: the optional features (DISM names) any one of which
   * the finding needs, when Microsoft files it under a server role. A server
   * with none of them installed is not affected (see lib/windows-roles.ts).
   * Absent otherwise, and from older heretix-api.
   */
  requiresFeatures?: string[]
  /**
   * The part of the product the vendor says the finding is in, verbatim
   * (Microsoft's tag for a Windows Server: "Role: DNS Server", "Windows
   * Kernel"). Absent when the source gives none, and from older heretix-api.
   */
  component?: string
}

export type BatchPackage = {
  package: string
  version: string
  ecosystem?: string
  // The source package an OS package was built from and its version, when known (see
  // Package.sourcePackage / sourceVersion). heretix-api matches Debian, Ubuntu and Alpine
  // packages by them; an older heretix-api ignores them.
  sourcePackage?: string
  sourceVersion?: string
}

export type BatchResultItem = {
  package: string
  version: string
  ecosystem?: string
  vulnerabilities: VulnSearchResult[]
  // How many matched, and whether `vulnerabilities` holds fewer (the most
  // severe ones). Absent from heretix-api releases that cut silently at 500.
  total?: number
  truncated?: boolean
  // With `excludeUnfixed`: how many findings were left out, and the ids they answer to.
  // Absent from a heretix-api that does not know the option (it leaves nothing out).
  excluded?: number
  excludedIds?: string[]
}

/** An ecosystem heretix-api has no data for, and how many of the searched packages belong to it. */
export type NoDataEcosystem = { ecosystem: string; packages: number }

/**
 * A build heretix-api cannot judge, and why (`coverage.unknownBuild`): an Exchange cumulative update with no fix
 * on record, a Windows release it has no data for, Microsoft data not loaded yet, ...
 */
export type UnknownBuild = { package: string; version: string; reason: string }

/** What an empty result of a search does not mean; absent from a heretix-api that does not say. */
export type SearchCoverage = { noData?: NoDataEcosystem[]; unknownBuild?: UnknownBuild[] }

// heretix-api runs only a few batch searches at once and answers another with 429 and
// a Retry-After. Scans send one after another, so this is met only when several run
// together; waiting for a free slot is better than failing the scan.
const BATCH_MAX_RETRIES = 5
const BATCH_RETRY_DEFAULT_SECONDS = 5
const BATCH_RETRY_MAX_SECONDS = 30

function retryAfterSeconds(header: string | null, maxSeconds = BATCH_RETRY_MAX_SECONDS): number {
  const n = Number(header)
  if (!header || !Number.isFinite(n) || n < 0) return BATCH_RETRY_DEFAULT_SECONDS
  return Math.min(Math.max(n, 1), maxSeconds)
}

// How long one batch search may take. Its time depends on whether heretix-api's database
// has the data in memory: one RHEL host's 523 packages took 4 s warm and 171 s once the
// database files had dropped out of the OS cache. A scan runs behind the scheduler or an
// upload that waits minutes (heretix-cli upload: 5 by default), so it is given that long.
const DEFAULT_BATCH_TIMEOUT_MS = 5 * 60_000

export function batchTimeoutMs(env: string | undefined = process.env.HERETIX_API_BATCH_TIMEOUT_MS): number {
  const n = Number(env)
  return env && Number.isFinite(n) && n > 0 ? n : DEFAULT_BATCH_TIMEOUT_MS
}

/**
 * `onCoverage` is told which ecosystems of the search heretix-api has no data for (its
 * `coverage.noData`) and which builds it cannot judge (`coverage.unknownBuild`, heretix-api 0.13
 * and later, otherwise empty); an older heretix-api does not say, and then it is not called.
 * `excludeUnfixed` leaves out unfixed findings no fix is coming for (lib/unfixed-findings.ts).
 */
export async function batchSearch(
  packages: BatchPackage[],
  onCoverage?: (noData: NoDataEcosystem[], unknownBuild: UnknownBuild[]) => void,
  options: { excludeUnfixed?: boolean } = {},
): Promise<BatchResultItem[]> {
  const [baseUrl, headers] = await Promise.all([getHeretixApiUrl(), apiHeaders()])
  const timeoutMs = batchTimeoutMs()
  for (let attempt = 0; ; attempt++) {
    let res: Response
    try {
      res = await fetchNoRedirect(`${baseUrl}/api/v1/vulnerabilities/search/batch`, {
        method: "POST",
        headers,
        body: JSON.stringify({ packages, ...(options.excludeUnfixed && { excludeUnfixed: true }) }),
        signal: AbortSignal.timeout(timeoutMs),
      })
    } catch (err) {
      // Not retried: asking again only doubles the load on a heretix-api that is already slow.
      if (err instanceof Error && err.name === "TimeoutError") {
        throw new Error(
          `heretix-api batch search did not answer within ${Math.round(timeoutMs / 1000)} s (${packages.length} packages). ` +
            "Its database may be reading from disk or busy; raise HERETIX_API_BATCH_TIMEOUT_MS if this persists."
        )
      }
      throw err
    }
    if (res.status === 429 && attempt < BATCH_MAX_RETRIES) {
      await res.text().catch(() => "")
      await new Promise((resolve) => setTimeout(resolve, retryAfterSeconds(res.headers.get("retry-after")) * 1000))
      continue
    }
    if (!res.ok) {
      throw new Error(`heretix-api batch error: ${res.status} ${await res.text()}`)
    }
    const data = await res.json()
    const noData = data.coverage?.noData
    const unknownBuild = data.coverage?.unknownBuild
    if (onCoverage && Array.isArray(noData)) onCoverage(noData, Array.isArray(unknownBuild) ? unknownBuild : [])
    return data.results ?? []
  }
}

/** One of heretix-api's data sources, from GET /api/v1/sources/status (heretix-api 0.11.0 and later). */
export type SourceStatus = {
  source: string
  label: string
  state: "ok" | "failed" | "stale" | "never_run"
  lastSuccessAt: string | null
  lastRunAt: string | null
  consecutiveFailures: number
  error: string | null
  fetchFailed: number | null
}

/** Whether each data source heretix-api collects is up to date; null from a heretix-api that does not say (404). */
export async function getSourceStatus(): Promise<SourceStatus[] | null> {
  const [baseUrl, headers] = await Promise.all([getHeretixApiUrl(), apiHeaders()])
  const res = await fetchNoRedirect(`${baseUrl}/api/v1/sources/status`, { headers, signal: AbortSignal.timeout(30_000) })
  if (res.status === 404) return null
  if (!res.ok) throw new Error(`heretix-api source status error: ${res.status} ${(await res.text()).slice(0, 200)}`)
  const data = await res.json()
  return Array.isArray(data.sources) ? data.sources : []
}

export async function searchVulnerabilities(params: {
  package?: string
  version?: string
  ecosystem?: string
  limit?: number
  offset?: number
}) {
  const [baseUrl, headers] = await Promise.all([getHeretixApiUrl(), apiHeaders()])
  const query = new URLSearchParams()
  if (params.package) query.set("package", params.package)
  if (params.version) query.set("version", params.version)
  if (params.ecosystem) query.set("ecosystem", params.ecosystem)
  if (params.limit) query.set("limit", String(params.limit))
  if (params.offset) query.set("offset", String(params.offset))

  const res = await fetchNoRedirect(
    `${baseUrl}/api/v1/vulnerabilities/search?${query}`,
    { headers, signal: AbortSignal.timeout(30_000) }
  )
  if (!res.ok) {
    throw new Error(`heretix-api search error: ${res.status}`)
  }
  return res.json()
}

// heretix-api's single search returns at most this many results per request,
// without saying whether there were more.
const SEARCH_PAGE_SIZE = 500
/** The most results one search in the console collects. */
export const SEARCH_MAX_RESULTS = 5_000

/**
 * Every result of a search, up to SEARCH_MAX_RESULTS, gathered page by page.
 * A single request stops silently at 500, which a Windows Server release
 * passes at once (thousands of CVEs, and the first 500 are the oldest).
 * heretix-api keeps a search's full result set for a few seconds, so the
 * later pages are cheap. truncated is true when there were more than the
 * maximum.
 */
export async function searchAllVulnerabilities(params: {
  package?: string
  version?: string
  ecosystem?: string
}): Promise<{ results: unknown[]; truncated: boolean; coverage?: SearchCoverage }> {
  const results: unknown[] = []
  let coverage: SearchCoverage | undefined
  for (let offset = 0; offset < SEARCH_MAX_RESULTS; offset += SEARCH_PAGE_SIZE) {
    const data = await searchVulnerabilities({ ...params, limit: SEARCH_PAGE_SIZE, offset })
    const page: unknown[] = data.results ?? []
    // The same on every page.
    coverage ??= data.coverage
    results.push(...page)
    if (page.length < SEARCH_PAGE_SIZE) return { results, truncated: false, coverage }
  }
  // Exactly at the maximum: one more result says whether anything was left out.
  const beyond: unknown[] = (await searchVulnerabilities({ ...params, limit: 1, offset: SEARCH_MAX_RESULTS })).results ?? []
  return { results, truncated: beyond.length > 0, coverage }
}

/** A suggested name and where heretix-api found it, so a name is never an unexplained guess. */
export type PackageSuggestion = {
  name: string
  /** nvd, osv or cna. */
  sources: string[]
  /** CPE / CNA vendors the name is found under; one the typed text matched comes first. */
  vendors: string[]
  /** Ecosystem families of the OSV packages with this name ("Debian", "npm"). */
  ecosystems: string[]
  matchedBy: "name" | "vendor"
}

export async function suggestPackages(params: {
  q: string
  ecosystem?: string
}): Promise<PackageSuggestion[]> {
  const [baseUrl, headers] = await Promise.all([getHeretixApiUrl(), apiHeaders()])
  const query = new URLSearchParams({ q: params.q })
  if (params.ecosystem) query.set("ecosystem", params.ecosystem)

  const res = await fetchNoRedirect(
    `${baseUrl}/api/v1/vulnerabilities/suggest?${query}`,
    { headers, signal: AbortSignal.timeout(10_000) }
  )
  if (!res.ok) {
    throw new HeretixApiError(res.status, `heretix-api suggest error: ${res.status}`)
  }
  const data = await res.json()
  // A heretix-api that has `details` but not every field of it (it gained
  // `ecosystems` after `vendors`) gets the missing ones as empty lists.
  if (Array.isArray(data.details)) {
    return data.details.map((d: Partial<PackageSuggestion> & { name: string }) => ({
      name: d.name,
      sources: d.sources ?? [],
      vendors: d.vendors ?? [],
      ecosystems: d.ecosystems ?? [],
      matchedBy: d.matchedBy ?? "name",
    }))
  }
  // A heretix-api from before `details` existed returns the names alone.
  return (data.suggestions ?? []).map((name: string) => ({
    name, sources: [], vendors: [], ecosystems: [], matchedBy: "name" as const,
  }))
}

export type CveCpeMatch = {
  cpe: string
  vendor: string
  product: string
}

/**
 * Reverse-resolves a CVE + the product label recorded on the alert (e.g.
 * "PAN-OS") to the CPE vendor:product NVD's own analysts already assigned to
 * that specific CVE. Returns null when heretix-api has no matching CPE data
 * for this CVE/product pair (no NVD analysis yet, or an ambiguous match) —
 * that is an expected, common outcome, not an error.
 */
export async function findCpeForCve(cveId: string, product: string): Promise<CveCpeMatch | null> {
  const [baseUrl, headers] = await Promise.all([getHeretixApiUrl(), apiHeaders()])
  const query = new URLSearchParams({ product })

  const res = await fetchNoRedirect(
    `${baseUrl}/api/v1/vulnerabilities/${encodeURIComponent(cveId)}/cpe?${query}`,
    { headers, signal: AbortSignal.timeout(10_000) }
  )
  if (res.status === 404) return null
  if (!res.ok) {
    throw new Error(`heretix-api cpe lookup error: ${res.status}`)
  }
  return res.json()
}

export type CpeSearchResult = {
  cpe: string
  parsed: { vendor: string; product: string; version: string | null }
  results: VulnSearchResult[]
  // How many matched, and whether there are more after this page. Absent from an older
  // heretix-api, whose pages also come in no fixed order (see searchAllByCPE).
  total?: number
  truncated?: boolean
}

export class HeretixApiError extends Error {
  constructor(public status: number, message: string) {
    super(message)
  }
}

/**
 * Whether an error means heretix-api cannot be used as it is set up: no answer, a failure of its
 * own, or a refused key. Not a request it turned down (400), something it does not have (404, an
 * older version) or its rate limit (429, over in a minute).
 */
export function isApiUnavailable(err: unknown): boolean {
  return !(err instanceof HeretixApiError) || ![400, 404, 429].includes(err.status)
}

// heretix-api limits each client to a number of requests per minute (1,200 by default) and
// answers the rest with 429 and a Retry-After up to the end of that minute. The metadata
// refresh looks up one vulnerability per request and can need thousands, and a scan
// searches each package registered by its CPE with a request of its own, so both wait out
// the limit rather than fail the requests they cannot send in time. An interactive search
// does not wait: it would hold the page for up to a minute.
const LOOKUP_MAX_RETRIES = 10
const LOOKUP_RETRY_MAX_SECONDS = 60

/** One page of a CPE search; searchAllByCPE gathers them all. */
async function searchCpePage(
  cpe: string,
  offset: number,
  options: { waitOnRateLimit?: boolean },
): Promise<CpeSearchResult> {
  const [baseUrl, headers] = await Promise.all([getHeretixApiUrl(), apiHeaders()])
  const query = new URLSearchParams({ cpe, limit: String(CPE_PAGE_SIZE), offset: String(offset) })
  for (let attempt = 0; ; attempt++) {
    const res = await fetchNoRedirect(
      `${baseUrl}/api/v1/vulnerabilities/search/cpe?${query}`,
      { headers, signal: AbortSignal.timeout(30_000) }
    )
    if (res.status === 429 && options.waitOnRateLimit && attempt < LOOKUP_MAX_RETRIES) {
      await res.text().catch(() => "")
      await new Promise((resolve) =>
        setTimeout(resolve, retryAfterSeconds(res.headers.get("retry-after"), LOOKUP_RETRY_MAX_SECONDS) * 1000)
      )
      continue
    }
    if (!res.ok) {
      const body = await res.json().catch(() => ({ error: res.statusText }))
      const msg = body?.error ?? `heretix-api CPE search error: ${res.status}`
      throw new HeretixApiError(res.status, msg)
    }
    return res.json()
  }
}

// The most heretix-api's CPE search returns per request.
const CPE_PAGE_SIZE = 100

export type CpeSearchAllResult = Pick<CpeSearchResult, "cpe" | "parsed" | "results"> & {
  /** How many matched; null when heretix-api did not say. */
  total: number | null
  /** There were more than `maxResults`. */
  truncated: boolean
  /** `results` is known to hold every finding, so one missing from it is no longer reported. */
  complete: boolean
}

/**
 * Every result of a CPE search, up to maxResults, gathered page by page. A single request
 * stops at 50 unless told otherwise, which FortiOS or PAN-OS a few releases behind passes.
 *
 * An older heretix-api pages its rows in no fixed order, so its pages can repeat a finding
 * or miss one: what they hold is worth having, but more than one of them is not complete.
 */
export async function searchAllByCPE(
  cpe: string,
  options: { waitOnRateLimit?: boolean; maxResults?: number } = {},
): Promise<CpeSearchAllResult> {
  const maxResults = options.maxResults ?? SEARCH_MAX_RESULTS
  const byId = new Map<string, VulnSearchResult>()
  for (let offset = 0; ; offset += CPE_PAGE_SIZE) {
    const page = await searchCpePage(cpe, offset, options)
    for (const v of page.results) if (!byId.has(v.id)) byId.set(v.id, v)
    const stable = typeof page.truncated === "boolean"
    const more = page.truncated ?? page.results.length === CPE_PAGE_SIZE
    if (more && offset + CPE_PAGE_SIZE < maxResults) continue
    return {
      cpe: page.cpe,
      parsed: page.parsed,
      results: [...byId.values()],
      total: page.total ?? null,
      truncated: more,
      complete: !more && (stable || offset === 0),
    }
  }
}

export async function getVulnerabilityById(id: string, options: { waitOnRateLimit?: boolean } = {}) {
  const [baseUrl, headers] = await Promise.all([getHeretixApiUrl(), apiHeaders()])
  for (let attempt = 0; ; attempt++) {
    const res = await fetchNoRedirect(
      `${baseUrl}/api/v1/vulnerabilities/${encodeURIComponent(id)}`,
      { headers, signal: AbortSignal.timeout(15_000) }
    )
    if (res.status === 429 && options.waitOnRateLimit && attempt < LOOKUP_MAX_RETRIES) {
      await res.text().catch(() => "")
      await new Promise((resolve) =>
        setTimeout(resolve, retryAfterSeconds(res.headers.get("retry-after"), LOOKUP_RETRY_MAX_SECONDS) * 1000)
      )
      continue
    }
    if (res.status === 404) return null
    if (!res.ok) throw new Error(`heretix-api lookup error: ${res.status}`)
    return res.json()
  }
}

export async function getStats() {
  const [baseUrl, headers] = await Promise.all([getHeretixApiUrl(), apiHeaders()])
  const res = await fetchNoRedirect(`${baseUrl}/api/v1/vulnerabilities/stats`, {
    headers,
    signal: AbortSignal.timeout(10_000),
  })
  if (!res.ok) throw new Error(`heretix-api stats error: ${res.status}`)
  return res.json()
}

/** A product catalog entry as heretix-api lists it: what a picker shows and the exact pairs a search by its name asks. */
export type CatalogListing = {
  name: string
  vendor: string
  product: string
  category: string
  aliases: string[]
  versionHint: string
  /** Where a search by the name looks: nvd, cna. Vendor advisories and OSV are not asked. */
  sources: string[]
  nvd: { vendor: string; products?: string[]; productPrefixes?: string[]; excludePrefixes?: string[] }[]
  cna: { vendors: string[]; products: string[] }[]
}

/** Throws when heretix-api has no catalog (an older version) or cannot be reached. */
export async function listCatalog(params: { q?: string } = {}): Promise<CatalogListing[]> {
  const [baseUrl, headers] = await Promise.all([getHeretixApiUrl(), apiHeaders()])
  const query = new URLSearchParams()
  if (params.q) query.set("q", params.q)

  const res = await fetchNoRedirect(
    `${baseUrl}/api/v1/catalog?${query}`,
    { headers, signal: AbortSignal.timeout(10_000) }
  )
  if (!res.ok) {
    throw new HeretixApiError(res.status, `heretix-api catalog error: ${res.status}`)
  }
  const data = await res.json()
  if (!Array.isArray(data.entries)) throw new Error("heretix-api catalog error: no entries")
  return data.entries
}

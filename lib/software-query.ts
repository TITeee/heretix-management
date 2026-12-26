/**
 * The Software page's state as URL search parameters, so a view can be linked to and
 * the back button works. Client-safe.
 *
 * `q` matches a name, a source package or a publisher, `version` a version (both
 * case-insensitive substrings). `type` holds ecosystems, `asset` asset ids, `tag` tag ids,
 * all repeated rather than comma-separated: an ecosystem typed by hand can hold a comma.
 * `sort` and `dir` are the column to sort by; without them the list is by name, and a
 * search puts exact matches first.
 */
import type { SeverityCounts } from "@/lib/severity"

export const SOFTWARE_PAGE_SIZES = [10, 15, 25, 50] as const
export const SOFTWARE_DEFAULT_PAGE_SIZE = 25

/** The type of an installed program, which has no ecosystem. No ecosystem has this name. */
export const INSTALLED_PROGRAM_TYPE = "installed-program"

export const SOFTWARE_SORT_COLUMNS = ["name", "version", "type", "asset", "tags", "details", "alerts"] as const
export type SoftwareSortColumn = (typeof SOFTWARE_SORT_COLUMNS)[number]

const MAX_TEXT_LENGTH = 200
const MAX_VALUES = 100

export type SoftwareQuery = {
  page: number
  pageSize: number
  q: string | null
  version: string | null
  types: string[]
  assets: string[]
  /** Tags of the asset, or of the package. */
  tags: string[]
  sort: { column: SoftwareSortColumn; desc: boolean } | null
}

export type SoftwareTag = { id: string; name: string; color: string | null; isDefault: boolean }

export type SoftwareRow = {
  id: string
  assetId: string
  assetName: string
  name: string
  version: string
  /** An ecosystem ("" for a package registered without one), or INSTALLED_PROGRAM_TYPE. */
  type: string
  sourcePackage: string | null
  location: string | null
  publisher: string | null
  installedFor: string[]
  /** The asset's tags and the package's, by name. */
  tags: SoftwareTag[]
  /** Open and in-progress alerts by severity tier; null for an installed program, which is not checked. */
  alerts: SeverityCounts | null
}

type Params = Record<string, string | string[] | undefined>

function values(params: Params, key: string): string[] {
  const v = params[key]
  const list = v === undefined ? [] : Array.isArray(v) ? v : [v]
  return [...new Set(list.map((s) => s.slice(0, MAX_TEXT_LENGTH)))].slice(0, MAX_VALUES)
}

function text(params: Params, key: string): string | null {
  return values(params, key)[0]?.trim() || null
}

export function parseSoftwareQuery(params: Params): SoftwareQuery {
  const size = Number(values(params, "size")[0])
  const column = SOFTWARE_SORT_COLUMNS.find((c) => c === values(params, "sort")[0])
  return {
    page: Math.min(1_000_000, Math.max(1, Math.floor(Number(values(params, "page")[0]) || 1))),
    pageSize: (SOFTWARE_PAGE_SIZES as readonly number[]).includes(size) ? size : SOFTWARE_DEFAULT_PAGE_SIZE,
    q: text(params, "q"),
    version: text(params, "version"),
    types: values(params, "type"),
    assets: values(params, "asset").filter(Boolean),
    tags: values(params, "tag").filter(Boolean),
    sort: column ? { column, desc: values(params, "dir")[0] === "desc" } : null,
  }
}

/** The URL parameters of a query, leaving out what is the default. */
export function softwareQueryToSearchParams(query: SoftwareQuery): URLSearchParams {
  const p = new URLSearchParams()
  if (query.page > 1) p.set("page", String(query.page))
  if (query.pageSize !== SOFTWARE_DEFAULT_PAGE_SIZE) p.set("size", String(query.pageSize))
  if (query.q) p.set("q", query.q)
  if (query.version) p.set("version", query.version)
  for (const type of query.types) p.append("type", type)
  for (const asset of query.assets) p.append("asset", asset)
  for (const tag of query.tags) p.append("tag", tag)
  if (query.sort) {
    p.set("sort", query.sort.column)
    p.set("dir", query.sort.desc ? "desc" : "asc")
  }
  return p
}

/** Whether the query narrows the list at all (the page, its size and the order do not). */
export function softwareQueryIsFiltered(query: SoftwareQuery): boolean {
  return !!query.q || !!query.version || query.types.length > 0 || query.assets.length > 0 || query.tags.length > 0
}

export function softwareTypeLabel(type: string): string {
  if (type === INSTALLED_PROGRAM_TYPE) return "Installed program"
  return type || "Other"
}

"use client"

import { useMemo, useTransition } from "react"
import Link from "next/link"
import { usePathname, useRouter } from "next/navigation"
import { Column, ColumnDef } from "@tanstack/react-table"
import { ArrowDown, ArrowUp, ArrowUpDown, X } from "lucide-react"
import { PackageAlertBadges } from "@/components/alerts/package-alert-badges"
import { DataTable } from "@/components/data-table/data-table"
import { DataTableFacetedFilter } from "@/components/data-table/data-table-faceted-filter"
import { TagBadge } from "@/components/tags/tag-badge"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  INSTALLED_PROGRAM_TYPE,
  SOFTWARE_SORT_COLUMNS,
  softwareQueryIsFiltered,
  softwareQueryToSearchParams,
  softwareTypeLabel,
  type SoftwareQuery,
  type SoftwareRow,
} from "@/lib/software-query"

function details(row: SoftwareRow): string[] {
  return [
    row.sourcePackage && row.sourcePackage !== row.name ? `Source: ${row.sourcePackage}` : null,
    row.publisher ? `Publisher: ${row.publisher}` : null,
    row.installedFor.length > 0 ? `Installed for: ${row.installedFor.join(", ")}` : null,
    row.location,
  ].filter((d): d is string => !!d)
}

function SortHeader({ column, label }: { column: Column<SoftwareRow>; label: string }) {
  const sorted = column.getIsSorted()
  const Icon = sorted === "asc" ? ArrowUp : sorted === "desc" ? ArrowDown : ArrowUpDown
  return (
    <Button variant="ghost" size="sm" className="-ml-2.5" onClick={() => column.toggleSorting()}>
      {label} <Icon className={sorted ? "ml-1 h-3 w-3" : "ml-1 h-3 w-3 text-muted-foreground"} aria-label={sorted ? `sorted ${sorted === "asc" ? "ascending" : "descending"}` : undefined} />
    </Button>
  )
}

const columns: ColumnDef<SoftwareRow>[] = [
  {
    accessorKey: "name",
    header: ({ column }) => <SortHeader column={column} label="Name" />,
    sortDescFirst: false,
    cell: ({ row }) => <span className="font-medium break-words">{row.original.name}</span>,
  },
  {
    accessorKey: "version",
    header: ({ column }) => <SortHeader column={column} label="Version" />,
    sortDescFirst: false,
    cell: ({ row }) => row.original.version
      ? <span className="font-mono text-sm break-all">{row.original.version}</span>
      : <span className="text-sm text-muted-foreground">Not registered</span>,
  },
  {
    accessorKey: "type",
    header: ({ column }) => <SortHeader column={column} label="Type" />,
    sortDescFirst: false,
    cell: ({ row }) => <Badge variant="outline" className="text-xs">{softwareTypeLabel(row.original.type)}</Badge>,
  },
  {
    id: "asset",
    accessorFn: (row) => row.assetName,
    header: ({ column }) => <SortHeader column={column} label="Asset" />,
    sortDescFirst: false,
    cell: ({ row }) => (
      <Link
        href={`/assets/${row.original.assetId}?tab=${row.original.type === INSTALLED_PROGRAM_TYPE ? "programs" : "packages"}`}
        className="text-sm hover:underline break-all"
      >
        {row.original.assetName}
      </Link>
    ),
  },
  {
    id: "tags",
    accessorFn: (row) => row.tags[0]?.name ?? "",
    sortDescFirst: false,
    header: ({ column }) => <SortHeader column={column} label="Tags" />,
    cell: ({ row }) => row.original.tags.length === 0 ? null : (
      <div className="flex flex-wrap gap-1">
        {row.original.tags.map((tag) => <TagBadge key={tag.id} tag={tag} />)}
      </div>
    ),
  },
  {
    id: "details",
    accessorFn: (row) => details(row)[0] ?? "",
    header: ({ column }) => <SortHeader column={column} label="Details" />,
    sortDescFirst: false,
    cell: ({ row }) => (
      <div className="text-xs text-muted-foreground whitespace-normal break-all">
        {details(row.original).map((d) => <div key={d}>{d}</div>)}
      </div>
    ),
  },
  {
    id: "alerts",
    accessorFn: (row) => row.alerts,
    // The most severe first: what one sorts by alerts for.
    sortDescFirst: true,
    header: ({ column }) => <SortHeader column={column} label="Alerts" />,
    cell: ({ row }) => row.original.alerts
      ? <PackageAlertBadges assetId={row.original.assetId} name={row.original.name} version={row.original.version} counts={row.original.alerts} />
      : <span className="text-sm text-muted-foreground whitespace-nowrap">Not checked</span>,
  },
]

// The order without a chosen column, except in a search, which puts exact matches first.
const BY_NAME = [{ id: "name", desc: false }]
/** Filter options for things with an id. One the URL names that is gone is still offered, so it can be unticked. */
function namedOptions(items: { id: string; name: string }[], selected: string[], goneLabel: string) {
  const known = new Set(items.map((i) => i.id))
  return [
    ...items.map((i) => ({ value: i.id, label: i.name })),
    ...selected.filter((id) => !known.has(id)).map((id) => ({ value: id, label: goneLabel })),
  ]
}

const count = (n: number, word: string) => `${n.toLocaleString("en-US")} ${word}${n === 1 ? "" : "s"}`

/**
 * What is installed across the assets, one row per asset and package or program: one page
 * the server fetched (lib/software-list.ts), with the filters and the page in the URL.
 */
export function SoftwareTable({ rows, total, assetCount, page, query, options }: {
  rows: SoftwareRow[]
  total: number
  /** Assets that hold at least one of the matching rows. */
  assetCount: number
  /** The page the rows are of: the last one when the URL asked for one past the end. */
  page: number
  query: SoftwareQuery
  options: { types: string[]; assets: { id: string; name: string }[]; tags: { id: string; name: string }[] }
}) {
  const router = useRouter()
  const pathname = usePathname()
  const [pending, startTransition] = useTransition()

  function navigate(next: SoftwareQuery) {
    const search = softwareQueryToSearchParams(next).toString()
    startTransition(() => router.replace(search ? `${pathname}?${search}` : pathname, { scroll: false }))
  }

  // A type named in the URL is offered even if nothing has it, so it can be unticked.
  const typeOptions = useMemo(
    () => [...new Set([...options.types, ...query.types])].map((value) => ({ value, label: softwareTypeLabel(value) }))
      .sort((a, b) => a.label.localeCompare(b.label)),
    [options.types, query.types]
  )
  const assetOptions = useMemo(() => namedOptions(options.assets, query.assets, "Deleted asset"), [options.assets, query.assets])
  const tagOptions = useMemo(() => namedOptions(options.tags, query.tags, "Deleted tag"), [options.tags, query.tags])

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <DataTableFacetedFilter
          title="Type"
          options={typeOptions}
          selected={new Set(query.types)}
          onSelectedChange={(next) => navigate({ ...query, types: [...next], page: 1 })}
          searchable
        />
        <DataTableFacetedFilter
          title="Asset"
          options={assetOptions}
          selected={new Set(query.assets)}
          onSelectedChange={(next) => navigate({ ...query, assets: [...next], page: 1 })}
          searchable
        />
        <DataTableFacetedFilter
          title="Tags"
          options={tagOptions}
          selected={new Set(query.tags)}
          onSelectedChange={(next) => navigate({ ...query, tags: [...next], page: 1 })}
          searchable
        />
        {softwareQueryIsFiltered(query) && (
          <Button variant="ghost" size="sm" onClick={() => navigate({ ...query, q: null, version: null, types: [], assets: [], tags: [], page: 1 })}>
            Reset <X className="ml-1 size-4" />
          </Button>
        )}
        <span className="ml-auto text-sm text-muted-foreground">
          {count(total, "result")} on {count(assetCount, "asset")}
        </span>
      </div>
      <DataTable
        columns={columns}
        data={rows}
        getRowId={(row) => row.id}
        filterColumn="name"
        filterPlaceholder="Name, source package or publisher..."
        secondFilterColumn="version"
        secondFilterPlaceholder="Version..."
        server={{
          rowCount: total,
          pageIndex: page - 1,
          pageSize: query.pageSize,
          sorting: query.sort ? [{ id: query.sort.column, desc: query.sort.desc }] : query.q ? [] : BY_NAME,
          search: { first: query.q ?? "", second: query.version ?? "" },
          pending,
          onPageChange: (pageIndex) => navigate({ ...query, page: pageIndex + 1 }),
          onPageSizeChange: (pageSize) => navigate({ ...query, pageSize, page: 1 }),
          onSortingChange: ([next]) => {
            const column = SOFTWARE_SORT_COLUMNS.find((c) => c === next?.id)
            navigate({ ...query, sort: column ? { column, desc: next.desc } : null, page: 1 })
          },
          onSearchChange: (which, value) => {
            const text = value.trim() || null
            navigate(which === "first" ? { ...query, q: text, page: 1 } : { ...query, version: text, page: 1 })
          },
        }}
      />
    </div>
  )
}

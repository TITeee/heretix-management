"use client"

import { useMemo, useState } from "react"
import Link from "next/link"
import { ColumnDef } from "@tanstack/react-table"
import { ArrowUpDown, ExternalLink, X } from "lucide-react"
import { DataTable } from "@/components/data-table/data-table"
import { DataTableFacetedFilter } from "@/components/data-table/data-table-faceted-filter"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { SEVERITY_COLORS, type SeverityCounts } from "@/lib/severity"
import { buildSourceRows, type SourceRow } from "@/lib/source-view"
import { DistroDataSummaryBadges, PackagesTable, fixSourceColumn, sourcePackageOf } from "./packages-table"
import { DISTRO_DATA_OPTIONS, mergeDistroData, type DistroData, type DistroDataCounts, type FixSourceCounts } from "@/lib/fix-source"
import { useAlertView } from "@/components/assets/alert-view"

type Packages = React.ComponentProps<typeof PackagesTable>["data"]

function sortableHeader(label: string) {
  return function Header({ column }: { column: { toggleSorting: () => void } }) {
    return (
      <Button variant="ghost" size="sm" onClick={() => column.toggleSorting()}>
        {label} <ArrowUpDown className="ml-1 h-3 w-3" />
      </Button>
    )
  }
}

const BADGES: { tier: keyof SeverityCounts; key: string; color: string; text: string }[] = [
  { tier: "critical", key: "CRITICAL", color: SEVERITY_COLORS.critical, text: "text-white" },
  { tier: "high", key: "HIGH", color: SEVERITY_COLORS.high, text: "text-white" },
  { tier: "medium", key: "MEDIUM", color: SEVERITY_COLORS.medium, text: "text-white" },
  { tier: "low", key: "LOW", color: SEVERITY_COLORS.low, text: "text-white" },
  { tier: "na", key: "UNKNOWN", color: SEVERITY_COLORS.na, text: "text-neutral-900" },
]

type FixSources = { counts: Record<string, FixSourceCounts>; ecosystem: string }

function buildColumns(assetId: string, fixSources: FixSources | undefined): ColumnDef<SourceRow>[] {
  return [
    {
      accessorKey: "name",
      header: sortableHeader("Source Package"),
      cell: ({ row }) => <span className="font-medium">{row.original.name}</span>,
    },
    {
      id: "binaries",
      accessorFn: (row) => row.binaries.length,
      header: sortableHeader("Binary Packages"),
      cell: ({ row }) => {
        const names = row.original.binaries
        const shown = names.slice(0, 3).join(", ")
        return (
          <span className="text-sm" title={names.join("\n")}>
            {names.length > 3 ? `${shown} +${names.length - 3}` : shown}
          </span>
        )
      },
    },
    {
      id: "alerts",
      // Sorted the way the Packages table sorts: how severe the worst finding is, then the volume.
      accessorFn: (row) => {
        const s = row.severities
        return s.critical * 1_000_000 + s.high * 10_000 + s.medium * 100 + s.low
      },
      header: sortableHeader("Findings"),
      cell: ({ row }) => {
        const { severities, count, name } = row.original
        if (count === 0) return <Badge variant="outline" className="rounded-md">0</Badge>
        const href = (severity?: string) =>
          `/alerts?assetId=${assetId}&sourcePackage=${encodeURIComponent(name)}${severity ? `&severity=${severity}` : ""}`
        return (
          <div className="flex items-center gap-1.5 flex-nowrap whitespace-nowrap">
            {BADGES.filter((b) => severities[b.tier] > 0).map((b) => (
              <Link key={b.key} href={href(b.key)}>
                <Badge style={{ backgroundColor: b.color }} className={`${b.text} cursor-pointer rounded-md`}>{severities[b.tier]}</Badge>
              </Link>
            ))}
            <Link href={href()} title={`All ${count} findings of this source package`}>
              <ExternalLink className="h-4 w-4 text-foreground" />
            </Link>
          </div>
        )
      },
    },
    ...(fixSources ? [fixSourceColumn<SourceRow>((r) => fixSources.counts[r.name], () => fixSources.ecosystem)] : []),
  ]
}

/**
 * The asset's packages, as the alert view says: per binary package (the Packages table), or one
 * row per source package with its findings.
 */
export function PackagesView({ data, assetId, findings, fixSources, distroDataCounts }: {
  data: Packages
  assetId: string
  findings: Record<string, SeverityCounts>
  /** AlmaLinux / Rocky Linux: findings with a fix by whose advisory they rest on, per source package. */
  fixSources?: FixSources
  /** AlmaLinux / Rocky Linux: the open alerts each Distro data choice takes in (lib/fix-source.ts countDistroData). */
  distroDataCounts?: DistroDataCounts
}) {
  const { view } = useAlertView()
  const rows = useMemo(() => buildSourceRows(data, sourcePackageOf, findings), [data, findings])
  const columns = useMemo(() => buildColumns(assetId, fixSources), [assetId, fixSources])
  // AlmaLinux / Rocky Linux: a source package's "Distro data" from its binary packages' (lib/fix-source.ts).
  const distroDataBySource = useMemo(() => {
    const values = new Map<string, (DistroData | null | undefined)[]>()
    for (const p of data) {
      const name = sourcePackageOf(p) ?? p.name
      values.set(name, [...(values.get(name) ?? []), p.distroData])
    }
    return new Map([...values].map(([name, v]) => [name, mergeDistroData(v)]))
  }, [data])
  const hasDistroData = useMemo(() => [...distroDataBySource.values()].some((d) => d), [distroDataBySource])
  const [distroDataFilter, setDistroDataFilter] = useState<Set<string>>(new Set())
  const filteredRows = useMemo(() => distroDataFilter.size === 0 ? rows : rows.filter((r) => {
    const d = distroDataBySource.get(r.name)
    return !!d && distroDataFilter.has(d)
  }), [rows, distroDataFilter, distroDataBySource])

  if (view === "binary") return <PackagesTable data={data} assetId={assetId} distroDataCounts={distroDataCounts} />
  return (
    <div className="space-y-3">
      {hasDistroData && (
        <div className="flex flex-wrap items-center gap-2">
          <DataTableFacetedFilter
            title="Distro data"
            options={DISTRO_DATA_OPTIONS}
            selected={distroDataFilter}
            onSelectedChange={setDistroDataFilter}
          />
          {distroDataFilter.size > 0 && (
            <Button variant="ghost" size="sm" onClick={() => setDistroDataFilter(new Set())}>
              Reset <X className="ml-1 size-4" />
            </Button>
          )}
          <DistroDataSummaryBadges assetId={assetId} selected={distroDataFilter} counts={distroDataCounts} />
        </div>
      )}
      <DataTable
        columns={columns}
        data={filteredRows}
        filterColumn="name"
        filterPlaceholder="Search source packages..."
        initialSorting={[{ id: "alerts", desc: true }]}
        initialPageSize={15}
      />
    </div>
  )
}

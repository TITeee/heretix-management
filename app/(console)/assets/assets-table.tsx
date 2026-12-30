"use client"

import { useRouter } from "next/navigation"
import { useMemo, useState } from "react"
import { DataTable } from "@/components/data-table/data-table"
import { DataTableFacetedFilter } from "@/components/data-table/data-table-faceted-filter"
import { Button } from "@/components/ui/button"
import { X } from "lucide-react"
import { SCHEDULE_LABELS } from "@/lib/host-schedule"
import { RESTART_LABELS, restartKinds } from "@/lib/host-restart"
import { assetColumns, type AssetRow } from "@/components/assets/columns"

const TYPE_OPTIONS = [
  { value: "host",         label: "Host" },
  { value: "docker_image", label: "Docker Image" },
]

const SCHEDULE_OPTIONS = Object.entries(SCHEDULE_LABELS).map(([value, label]) => ({ value, label }))

const RESTART_OPTIONS = Object.entries(RESTART_LABELS).map(([value, label]) => ({ value, label }))

export function AssetsTable({ data }: { data: AssetRow[] }) {
  const router = useRouter()
  const [typeFilter, setTypeFilter] = useState<Set<string>>(new Set())
  const [scheduleFilter, setScheduleFilter] = useState<Set<string>>(new Set())
  const [restartFilter, setRestartFilter] = useState<Set<string>>(new Set())
  const [tagFilter, setTagFilter] = useState<Set<string>>(new Set())
  const [licenseFilter, setLicenseFilter] = useState<Set<string>>(new Set())

  const tagOptions = useMemo(() =>
    [...new Map(data.flatMap(a => a.tags).map(t => [t.id, t])).values()]
      .sort((a, b) => a.name.localeCompare(b.name))
      .map(t => ({ value: t.id, label: t.name })),
    [data]
  )

  const licenseOptions = useMemo(() =>
    [...new Set(data.flatMap(a => a.licenses))].sort().map(v => ({ value: v, label: v })),
    [data]
  )

  const filteredData = useMemo(() =>
    data.filter(a => {
      if (typeFilter.size > 0 && !typeFilter.has(a.assetType)) return false
      if (scheduleFilter.size > 0 && !scheduleFilter.has(a.schedule)) return false
      if (restartFilter.size > 0 && !restartKinds(a.restart).some(k => restartFilter.has(k))) return false
      if (tagFilter.size > 0 && !a.tags.some(t => tagFilter.has(t.id))) return false
      if (licenseFilter.size > 0 && !a.licenses.some(l => licenseFilter.has(l))) return false
      return true
    }),
    [data, typeFilter, scheduleFilter, restartFilter, tagFilter, licenseFilter]
  )

  const hasFilter = typeFilter.size > 0 || scheduleFilter.size > 0 || restartFilter.size > 0 || tagFilter.size > 0 || licenseFilter.size > 0

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2">
        <DataTableFacetedFilter
          title="Type"
          options={TYPE_OPTIONS}
          selected={typeFilter}
          onSelectedChange={setTypeFilter}
        />
        <DataTableFacetedFilter
          title="Schedule"
          options={SCHEDULE_OPTIONS}
          selected={scheduleFilter}
          onSelectedChange={setScheduleFilter}
        />
        <DataTableFacetedFilter
          title="Restart"
          options={RESTART_OPTIONS}
          selected={restartFilter}
          onSelectedChange={setRestartFilter}
        />
        <DataTableFacetedFilter
          title="Tags"
          options={tagOptions}
          selected={tagFilter}
          onSelectedChange={setTagFilter}
        />
        <DataTableFacetedFilter
          title="License"
          options={licenseOptions}
          selected={licenseFilter}
          onSelectedChange={setLicenseFilter}
          searchable
        />
        {hasFilter && (
          <Button variant="ghost" size="sm" onClick={() => { setTypeFilter(new Set()); setScheduleFilter(new Set()); setRestartFilter(new Set()); setTagFilter(new Set()); setLicenseFilter(new Set()) }}>
            Reset <X className="ml-1 size-4" />
          </Button>
        )}
      </div>
      <DataTable
        columns={assetColumns}
        data={filteredData}
        filterColumn="name"
        filterPlaceholder="Search by name or hostname..."
        onRowClick={(row) => router.push(`/assets/${row.id}`)}
        initialColumnVisibility={{ scannedAt: false }}
      />
    </div>
  )
}

"use client"

import { isMyTeamsFilter } from "@/lib/alerts/my-teams"
import { useAccess } from "@/components/access/access-provider"
import React, { useMemo, useState, useTransition } from "react"
import { usePathname, useRouter } from "next/navigation"
import type { SortingState } from "@tanstack/react-table"
import { Download, X } from "lucide-react"
import { toast } from "sonner"
import { DataTable } from "@/components/data-table/data-table"
import { DataTableDateRangeFilter } from "@/components/data-table/data-table-date-range-filter"
import { DataTableFacetedFilter } from "@/components/data-table/data-table-faceted-filter"
import { Button } from "@/components/ui/button"
import { buttonVariants } from "@/components/ui/button-variants"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import { AlertDetailSheet, StatusIcon, statusColorClass, StatusOptionLabel } from "@/components/alerts/alert-detail-sheet"
import { STATUS_LABELS } from "@/lib/severity"
import { boundToLocalDay, endOfLocalDay, startOfLocalDay } from "@/lib/date-range"
import { fixStatusLabel, fixStatusSortKey } from "@/lib/fix-status"
import { cn } from "@/lib/utils"
import type { Alert } from "@/lib/alerts/list-filters"
import type { AlertListFacets } from "@/lib/alerts/query"
import {
  type AlertQuery, type SortColumn, DEFAULT_SORT, NONE, SORT_COLUMNS, alertQueryToSearchParams, parseAlertQuery,
} from "@/lib/alerts/query-params"
import { CVSS_OPTIONS, DEFAULT_COLUMN_VISIBILITY, DUE_OPTIONS, FIX_OPTIONS, GroupExpansionProvider, IN_USE_OPTIONS, KEV_OPTIONS, STATUS_OPTIONS, buildColumns } from "./alerts-table"
import { AlertsMoreMenu } from "./alerts-more-menu"

// Links can ask for alerts with no rating at all (the asset page's N/A badge).
const SEVERITY_OPTIONS = [...CVSS_OPTIONS, { value: "na", label: "N/A" }]

const DEPENDENCY_OPTIONS = [
  { value: "direct", label: "Direct" },
  { value: "indirect", label: "Indirect" },
]

const INVENTORY_OPTIONS = [
  { value: "missing", label: "Not in inventory" },
  { value: "present", label: "In inventory" },
]

type ListFilterKey =
  | "assetIds" | "statuses" | "severityTiers" | "risks" | "ecosystems" | "sources" | "tagIds" | "teamIds"
  | "dependencies" | "inventories" | "dues" | "distroLabels" | "fixStatuses" | "fixes" | "inUses"

/**
 * The Alerts list: one page the server fetched (lib/alerts/query.ts), with
 * every filter, the searches, the sort and the page in the URL, so a view can
 * be linked to and the back button works.
 */
export function AlertsList({ rows, total, query, facets, slaEnabled, hasVex }: {
  rows: Alert[]
  total: number
  query: AlertQuery
  facets: AlertListFacets
  slaEnabled: boolean
  hasVex: boolean
}) {
  const router = useRouter()
  const pathname = usePathname()
  const [pending, startTransition] = useTransition()
  const [selected, setSelected] = useState<Alert | null>(null)
  const [open, setOpen] = useState(false)
  const [selectedAlerts, setSelectedAlerts] = useState<Alert[]>([])
  const [bulkStatus, setBulkStatus] = useState("")
  const [bulkLoading, setBulkLoading] = useState(false)
  const access = useAccess()
  // Selected alerts the user may not change: the change would be refused as a whole, so say so first.
  // For a whole filtered view only this page's rows are known here; the route judges the rest and names the teams.
  const foreignSelected = selectedAlerts.filter((a) => !access.canEditAsset(a.asset?.teamId)).length

  function navigate(next: AlertQuery) {
    const search = alertQueryToSearchParams(next).toString()
    startTransition(() => router.replace(search ? `${pathname}?${search}` : pathname, { scroll: false }))
  }

  /** A filter changed: back to the first page. */
  function setFilter(key: ListFilterKey, values: Set<string>) {
    navigate({ ...query, [key]: [...values], page: 1 })
  }

  const assetOptions = useMemo(
    () => facets.assets.map((a) => ({ value: a.id, label: a.name || a.hostname })),
    [facets.assets]
  )
  const ecosystemOptions = useMemo(() => facets.ecosystems.map((e) => ({ value: e, label: e })), [facets.ecosystems])
  const sourcesOptions = useMemo(() => facets.sources.map((s) => ({ value: s, label: s.toUpperCase() })), [facets.sources])
  const tagOptions = useMemo(() => facets.tags.map((t) => ({ value: t.id, label: t.name })), [facets.tags])
  // Offered once there is a team; "No team" beside them when some asset has none.
  const teamOptions = useMemo(
    () => facets.teams.length
      ? [...facets.teams.map((t) => ({ value: t.id, label: t.name })), ...(facets.hasUnassigned ? [{ value: "none", label: "No team" }] : [])]
      : [],
    [facets.teams, facets.hasUnassigned]
  )
  // As the old list: one option per rating present, plus None; hidden when there are none.
  const distroOptions = useMemo(
    () => facets.distroLabels.length
      ? [...facets.distroLabels.map((l) => ({ value: l, label: l })), { value: NONE, label: "None" }]
      : [],
    [facets.distroLabels]
  )
  const fixStatusOptions = useMemo(
    () => facets.fixStatuses.length
      ? [
          ...[...facets.fixStatuses]
            .sort((x, y) => fixStatusSortKey(x)! - fixStatusSortKey(y)! || x.localeCompare(y))
            .map((s) => ({ value: s, label: fixStatusLabel(s)! })),
          { value: NONE, label: "None" },
        ]
      : [],
    [facets.fixStatuses]
  )

  const defaults = parseAlertQuery({})
  const hasFilter =
    query.assetIds.length > 0 || query.severityTiers.length > 0 || query.risks.length > 0 || query.ecosystems.length > 0 ||
    query.sources.length > 0 || query.tagIds.length > 0 || query.teamIds.length > 0 || query.dependencies.length > 0 || query.inventories.length > 0 ||
    query.dues.length > 0 || query.distroLabels.length > 0 || query.fixStatuses.length > 0 || query.fixes.length > 0 || query.inUses.length > 0 ||
    query.packageName !== null || query.packageVersion !== null || query.sourcePackage !== null || query.detectedFrom !== null || query.detectedTo !== null ||
    query.statuses.join(",") !== defaults.statuses.join(",")

  // A status changed from a row or the detail sheet shows at once; the server's
  // own copy replaces it on the next load (a row's select reloads when saved,
  // the sheet when it closes).
  const [statusOverrides, setStatusOverrides] = useState<Record<string, string>>({})
  const [overridesFor, setOverridesFor] = useState(rows)
  if (overridesFor !== rows) {
    setOverridesFor(rows)
    setStatusOverrides({})
  }
  const shownRows = useMemo(() => {
    if (Object.keys(statusOverrides).length === 0) return rows
    const apply = (a: Alert): Alert => (statusOverrides[a.id] ? { ...a, status: statusOverrides[a.id] } : a)
    return rows.map((r) => ({ ...apply(r), ...(r._groupMembers ? { _groupMembers: r._groupMembers.map(apply) } : {}) }))
  }, [rows, statusOverrides])

  function handleStatusChange(alertId: string, status: string) {
    setStatusOverrides((prev) => ({ ...prev, [alertId]: status }))
    setSelected((prev) => (prev?.id === alertId ? { ...prev, status } : prev))
  }

  function handleSheetOpenChange(next: boolean) {
    setOpen(next)
    if (!next && Object.keys(statusOverrides).length > 0) router.refresh()
  }

  const columns = useMemo(() => buildColumns(handleStatusChange), [])

  // Every row of the page is selected and the list has more: offer the whole view.
  const [selectedRowCount, setSelectedRowCount] = useState(0)
  const [allMatching, setAllMatching] = useState(false)
  const [allMatchingFor, setAllMatchingFor] = useState(rows)
  if (allMatchingFor !== rows) {
    setAllMatchingFor(rows)
    setAllMatching(false)
  }
  const canSelectAllMatching = rows.length > 0 && selectedRowCount === rows.length && total > rows.length

  async function handleBulkStatusChange() {
    if (!bulkStatus || (selectedAlerts.length === 0 && !allMatching)) return
    const label = STATUS_LABELS[bulkStatus] ?? bulkStatus
    if (allMatching && !window.confirm(`Change every alert in all ${total.toLocaleString("en-US")} rows of this list to ${label}?`)) return
    setBulkLoading(true)
    try {
      const res = await fetch("/api/alerts/bulk", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          allMatching
            ? { status: bulkStatus, query: alertQueryToSearchParams({ ...query, page: 1 }).toString(), expectedRows: total }
            : { status: bulkStatus, ids: selectedAlerts.map((a) => a.id) }
        ),
      })
      const data = await res.json()
      if (!res.ok) {
        toast.error(data.error ?? "Update failed.", { style: { background: "#e11d48", color: "#fff", border: "none" } })
      } else {
        toast.success(`${data.updated.toLocaleString("en-US")} alert${data.updated !== 1 ? "s" : ""} set to ${label}.`, {
          style: { background: "#0d9488", color: "#fff", border: "none" },
        })
        setBulkStatus("")
        setAllMatching(false)
      }
    } catch {
      toast.error("Update failed.", { style: { background: "#e11d48", color: "#fff", border: "none" } })
    } finally {
      setBulkLoading(false)
      router.refresh()
    }
  }

  const exportParams = alertQueryToSearchParams({ ...query, page: 1 })
  const exportHref = (format: "xlsx" | "json") => {
    exportParams.set("format", format)
    return `/api/alerts/export?${exportParams}`
  }

  const sorting: SortingState = [{ id: query.sort.column, desc: query.sort.desc }]

  return (
    <div className="space-y-4">
      <AlertsMoreMenu hasVex={hasVex} vexAssetId={query.assetIds.length === 1 ? query.assetIds[0] : undefined} />

      {isMyTeamsFilter(query.teamIds, access.teamIds) && (
        <p className="text-sm text-muted-foreground">
          Showing the alerts of your teams and of the assets with no team.{" "}
          <button type="button" className="underline hover:text-foreground" onClick={() => setFilter("teamIds", new Set())}>
            Show every team
          </button>
        </p>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <DataTableFacetedFilter title="Asset" options={assetOptions} selected={new Set(query.assetIds)} onSelectedChange={(v) => setFilter("assetIds", v)} searchable />
        <DataTableFacetedFilter title="Status" options={STATUS_OPTIONS} selected={new Set(query.statuses)} onSelectedChange={(v) => setFilter("statuses", v)} />
        <DataTableDateRangeFilter
          title="Detected"
          from={query.detectedFrom ? boundToLocalDay(query.detectedFrom) : undefined}
          to={query.detectedTo ? boundToLocalDay(query.detectedTo) : undefined}
          onChange={({ from, to }) =>
            navigate({ ...query, detectedFrom: from ? startOfLocalDay(from) : null, detectedTo: to ? endOfLocalDay(to) : null, page: 1 })}
        />
        <DataTableFacetedFilter title="Severity" options={SEVERITY_OPTIONS} selected={new Set(query.severityTiers)} onSelectedChange={(v) => setFilter("severityTiers", v)} />
        {distroOptions.length > 0 && (
          <DataTableFacetedFilter title="Distro Rating" options={distroOptions} selected={new Set(query.distroLabels)} onSelectedChange={(v) => setFilter("distroLabels", v)} searchable />
        )}
        {fixStatusOptions.length > 0 && (
          <DataTableFacetedFilter title="Fix Status" options={fixStatusOptions} selected={new Set(query.fixStatuses)} onSelectedChange={(v) => setFilter("fixStatuses", v)} />
        )}
        <DataTableFacetedFilter title="Fix available" options={FIX_OPTIONS} selected={new Set(query.fixes)} onSelectedChange={(v) => setFilter("fixes", v)} />
        <DataTableFacetedFilter title="Risk" options={KEV_OPTIONS} selected={new Set(query.risks)} onSelectedChange={(v) => setFilter("risks", v)} />
        <DataTableFacetedFilter title="Ecosystem" options={ecosystemOptions} selected={new Set(query.ecosystems)} onSelectedChange={(v) => setFilter("ecosystems", v)} searchable />
        <DataTableFacetedFilter title="Sources" options={sourcesOptions} selected={new Set(query.sources)} onSelectedChange={(v) => setFilter("sources", v)} />
        <DataTableFacetedFilter title="Tags" options={tagOptions} selected={new Set(query.tagIds)} onSelectedChange={(v) => setFilter("tagIds", v)} searchable />
        {(teamOptions.length > 0 || query.teamIds.length > 0) && (
          <DataTableFacetedFilter title="Team" options={teamOptions} selected={new Set(query.teamIds)} onSelectedChange={(v) => setFilter("teamIds", v)} />
        )}
        <DataTableFacetedFilter title="Dependency" options={DEPENDENCY_OPTIONS} selected={new Set(query.dependencies)} onSelectedChange={(v) => setFilter("dependencies", v)} />
        <DataTableFacetedFilter title="Inventory" options={INVENTORY_OPTIONS} selected={new Set(query.inventories)} onSelectedChange={(v) => setFilter("inventories", v)} />
        <DataTableFacetedFilter title="In use" options={IN_USE_OPTIONS} selected={new Set(query.inUses)} onSelectedChange={(v) => setFilter("inUses", v)} />
        {slaEnabled && (
          <DataTableFacetedFilter title="Due" options={DUE_OPTIONS} selected={new Set(query.dues)} onSelectedChange={(v) => setFilter("dues", v)} />
        )}
        {/* Exact matches other screens link with, shown so the narrowing is never invisible. */}
        {query.packageName && (
          <FilterChip label={`Package: ${query.packageName}`} onRemove={() => navigate({ ...query, packageName: null, page: 1 })} />
        )}
        {query.sourcePackage && (
          <FilterChip label={`Source package: ${query.sourcePackage}`} onRemove={() => navigate({ ...query, sourcePackage: null, page: 1 })} />
        )}
        {query.packageVersion && (
          <FilterChip label={`Version: ${query.packageVersion}`} onRemove={() => navigate({ ...query, packageVersion: null, page: 1 })} />
        )}
        {hasFilter && (
          <Button variant="ghost" size="sm" onClick={() => navigate(defaults)}>
            Reset <X className="ml-1 size-4" />
          </Button>
        )}
      </div>

      {(canSelectAllMatching || allMatching) && (
        <div className="flex items-center justify-center gap-2 rounded-md border bg-muted/50 px-3 py-2 text-sm">
          {allMatching ? (
            <>
              <span>All {total.toLocaleString("en-US")} rows of this list are selected.</span>
              <Button variant="link" size="sm" className="h-auto p-0" onClick={() => setAllMatching(false)}>Clear selection</Button>
            </>
          ) : (
            <>
              <span>All {rows.length} rows on this page are selected.</span>
              <Button variant="link" size="sm" className="h-auto p-0" onClick={() => setAllMatching(true)}>
                Select all {total.toLocaleString("en-US")} rows of this list
              </Button>
            </>
          )}
        </div>
      )}

      <GroupExpansionProvider>
      <DataTable
        columns={columns}
        data={shownRows}
        filterColumn="packageName"
        filterPlaceholder="Search by package name..."
        secondFilterColumn="externalId"
        secondFilterPlaceholder="Vuln ID..."
        onRowClick={(row) => { setSelected(row); setOpen(true) }}
        enableRowSelection
        getRowId={(row) => row.id}
        onRowSelectionChange={(selectedRows) => {
          setSelectedRowCount(selectedRows.length)
          setSelectedAlerts(selectedRows.flatMap((r) => r._groupMembers ?? [r]))
          if (selectedRows.length < rows.length) setAllMatching(false)
        }}
        initialColumnVisibility={DEFAULT_COLUMN_VISIBILITY}
        server={{
          rowCount: total,
          pageIndex: query.page - 1,
          pageSize: query.pageSize,
          sorting,
          search: { first: query.q ?? "", second: query.vuln ?? "" },
          pending,
          onPageChange: (pageIndex) => navigate({ ...query, page: pageIndex + 1 }),
          onPageSizeChange: (pageSize) => navigate({ ...query, pageSize, page: 1 }),
          onSortingChange: (next) => {
            const s = next[0]
            const column = s && (SORT_COLUMNS as readonly string[]).includes(s.id) ? (s.id as SortColumn) : null
            navigate({ ...query, sort: column ? { column, desc: s.desc } : DEFAULT_SORT, page: 1 })
          },
          onSearchChange: (which, value) => {
            const text = value.trim() || null
            navigate(which === "first" ? { ...query, q: text, page: 1 } : { ...query, vuln: text, page: 1 })
          },
        }}
        headerActions={
          <div className="flex items-center gap-2">
            <div className="relative group">
              <button type="button" className={cn(buttonVariants({ variant: "outline", size: "sm" }))}>
                <Download className="h-4 w-4" />
                Export
              </button>
              <div className="absolute right-0 top-full z-10 mt-1 hidden group-focus-within:flex group-hover:flex flex-col rounded-md border bg-popover shadow-md min-w-30">
                <a href={exportHref("xlsx")} className="px-3 py-2 text-sm text-left hover:bg-accent rounded-t-md">Excel</a>
                <a href={exportHref("json")} className="px-3 py-2 text-sm text-left hover:bg-accent rounded-b-md">JSON</a>
              </div>
            </div>
            {access.canWrite && (selectedAlerts.length > 0 || allMatching) && (
              <>
                <span className="text-sm text-muted-foreground">
                  {allMatching ? `All ${total.toLocaleString("en-US")} rows selected` : `${selectedAlerts.length} selected`}
                </span>
                <Select value={bulkStatus} onValueChange={(v) => { if (v) setBulkStatus(v) }}>
                  <SelectTrigger className="h-8 w-44 text-sm">
                    <span className="flex items-center gap-1.5">
                      {bulkStatus && <StatusIcon status={bulkStatus} />}
                      <SelectValue>
                        {bulkStatus
                          ? <span className={statusColorClass(bulkStatus)}>{STATUS_LABELS[bulkStatus] ?? bulkStatus}</span>
                          : <span className="text-muted-foreground">Change status...</span>}
                      </SelectValue>
                    </span>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="open"><StatusOptionLabel status="open" label="Open" /></SelectItem>
                    <SelectItem value="in_progress"><StatusOptionLabel status="in_progress" label="In Progress" /></SelectItem>
                    <SelectItem value="resolved"><StatusOptionLabel status="resolved" label="Resolved" /></SelectItem>
                    <TooltipProvider>
                      <Tooltip>
                        <TooltipTrigger render={
                          <SelectItem value="ignored" disabled className="data-disabled:pointer-events-auto">
                            <StatusOptionLabel status="ignored" label="Ignored" />
                          </SelectItem>
                        } />
                        <TooltipContent side="right">
                          Ignoring an alert requires a reason — set it from the alert detail panel
                        </TooltipContent>
                      </Tooltip>
                    </TooltipProvider>
                  </SelectContent>
                </Select>
                {foreignSelected > 0 && (
                  <span className="text-sm text-amber-700 dark:text-amber-400">
                    {foreignSelected.toLocaleString("en-US")} of them {foreignSelected === 1 ? "is" : "are"} on assets of teams you are not in
                  </span>
                )}
                <Button size="sm" onClick={handleBulkStatusChange} disabled={!bulkStatus || bulkLoading || foreignSelected > 0}>
                  {bulkLoading ? "Applying..." : "Apply"}
                </Button>
              </>
            )}
          </div>
        }
      />
      </GroupExpansionProvider>
      <AlertDetailSheet
        key={selected?.id}
        alert={selected}
        group={selected?._groupMembers && {
          sourcePackage: selected.sourcePackage ?? selected.packageName,
          members: selected._groupMembers.map((m) => ({ id: m.id, packageName: m.packageName })),
        }}
        open={open}
        onOpenChange={handleSheetOpenChange}
        onStatusChange={handleStatusChange}
      />
    </div>
  )
}

function FilterChip({ label, onRemove }: { label: string; onRemove: () => void }) {
  return (
    <span className="inline-flex h-8 items-center gap-1 rounded-md border border-dashed px-2 text-sm">
      {label}
      <button type="button" onClick={onRemove} className="rounded p-0.5 text-muted-foreground hover:bg-accent hover:text-foreground" aria-label={`Remove ${label}`}>
        <X className="size-3.5" />
      </button>
    </span>
  )
}

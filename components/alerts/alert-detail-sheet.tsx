"use client"

import React, { useEffect, useRef, useState } from "react"
import { VulnDetail, DetailSkeleton, NvdTab, OsvTab, AdvisoryTab, CnaTab, AffectedModules, SeverityBadge, Workarounds, hasCnaData } from "@/components/alerts/vuln-detail-tabs"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Textarea } from "@/components/ui/textarea"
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
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Clock, TrendingUp, TrendingDown, AlertTriangle, History, ShieldCheck, GitBranch, CircleHelp, Sparkles, Info, CircleAlert, CircleCheck, CircleMinus, User, ChevronDown, ChevronRight } from "lucide-react"
import type { DependentsData, DependentsEntry } from "@/lib/dependents"
import { FaTriangleExclamation, FaVirus, FaCircleExclamation } from "react-icons/fa6"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { buttonVariants } from "@/components/ui/button-variants"
import { cn } from "@/lib/utils"
import { sendAlertChange, statusFailureText } from "@/lib/api-client"
import { groupAlertIds, notesAlertIds, type GroupMember } from "@/lib/alerts/group-change"
import { toastError } from "@/lib/toast-error"
import { getSlaStatus, formatDaysUntilDue } from "@/lib/sla"
import { INTERNET_FACING_TAG } from "@/lib/default-tags"
import { BodTimelineDetail, type BodTimelineAlert } from "@/components/alerts/bod-timeline"
import { graceEndsAt } from "@/lib/scan-resolve"
import { STATUS_LABELS, STATUS_COLORS } from "@/lib/severity"
import { EVENT_LABELS } from "@/lib/alerts/event-text"
import { CvssVectorTooltip } from "@/components/alerts/cvss-vector-tooltip"
import { cvssVersionLabel } from "@/lib/cvss"
import { TagBadge } from "@/components/tags/tag-badge"
import { distroPriorityLabel } from "@/lib/distro-priority"
import { fixStatusLabel, borrowedFixStatusNote } from "@/lib/fix-status"
import { distroAdvisoryUrl, distroName, fixSourceOf } from "@/lib/fix-source"
import { FixSourceBadge, fixSourceHint } from "@/components/alerts/fix-source-badge"
import { IGNORE_REASONS, IGNORE_REASON_HINTS, isIgnoreReason, VEX_JUSTIFICATION_LABELS } from "@/lib/vex"

// Minimum Alert fields required by the detail sheet
export type SheetAlert = {
  id: string
  assetId: string
  packageName: string
  packageVersion: string
  ecosystem: string
  /** The source package a binary package is built from (perl-base: perl); not every caller has it. */
  sourcePackage?: string | null
  externalId: string
  sources: string[]
  cvssScore: number | null
  cvssVector: string | null
  severity?: string | null
  summary: string | null
  isKev: boolean
  epssScore: number | null
  epssPercentile: number | null
  status: string
  notes: string | null
  resolveReason: string | null
  vexJustification?: string | null
  ignoreReason?: string | null
  // Set aside by a scan because the server does not run the role this CVE is in.
  notApplicableByScan?: boolean
  fixedVersion?: string | null
  /** The AlmaLinux / Rocky Linux advisory that matched (lib/fix-source.ts); absent when the caller did not load it. */
  distroAdvisory?: string | null
  approximateMatch?: boolean
  distroPriority?: string | null
  // The part of the product the vendor says the CVE is in (Windows Server: "Role: DNS Server").
  component?: string | null
  fixStatus?: string | null
  fixStatusDetail?: string | null
  detectedAt: Date
  dueDate: Date | null
  resolvedAt: Date | null
  asset: { id: string; name: string; hostname: string }
}

type AlertTag = { id: string; name: string; color: string | null; description: string | null; isDefault?: boolean }
type AlertTags = { assetTags: AlertTag[]; packageTags: AlertTag[] }

function TagList({ tags }: { tags: AlertTag[] | undefined }) {
  if (!tags) return null
  if (tags.length === 0) return <span className="text-muted-foreground">None</span>
  return (
    <div className="flex flex-wrap gap-1">
      {tags.map((tag) => (
        <Link key={tag.id} href={`/tags/${tag.id}`} title={tag.description ?? undefined}>
          <TagBadge tag={tag} className="hover:bg-accent" />
        </Link>
      ))}
    </div>
  )
}

/** An ignore judgment recorded for this same finding on another asset. */
export type VexSuggestion = {
  reason: string
  justification: string | null
  assetName: string
  assetTags: string[]
  environmentDiffers: boolean
  requiresReverification: boolean
  decidedBy: string | null
  decidedAt: string
}

export const STATUS_ICON_MAP: Record<string, { icon: React.ComponentType<{ className?: string }>; className: string }> = {
  open:        { icon: CircleAlert, className: "h-3.5 w-3.5 text-red-500" },
  in_progress: { icon: Clock,       className: "h-3.5 w-3.5 text-blue-500" },
  resolved:    { icon: CircleCheck, className: "h-3.5 w-3.5 text-green-600" },
  ignored:     { icon: CircleMinus, className: "h-3.5 w-3.5 text-muted-foreground" },
}

export function StatusIcon({ status }: { status: string }) {
  const entry = STATUS_ICON_MAP[status]
  if (!entry) return null
  const Icon = entry.icon
  return <Icon className={entry.className} />
}

// Strips the icon's size classes, leaving just its color, so a label can be
// tinted to match without inheriting the icon's h-*/w-* sizing.
export function statusColorClass(status: string): string {
  return STATUS_ICON_MAP[status]?.className.replace(/h-\S+ w-\S+ /, "") ?? ""
}

// Pale status-tinted trigger background, shared by every Status select so the
// alert detail panel's picker matches the alerts table's.
export function statusSelectStyle(status: string): React.CSSProperties {
  const color = STATUS_COLORS[status as keyof typeof STATUS_COLORS] ?? "#888"
  return {
    backgroundColor: `color-mix(in srgb, ${color} 15%, transparent)`,
    borderColor: `color-mix(in srgb, ${color} 40%, transparent)`,
  }
}

function UserBadge({ name }: { name: string }) {
  return (
    <Badge className="text-xs px-1.5 py-0 gap-1">
      <User className="h-3 w-3" />
      {name}
    </Badge>
  )
}

export function StatusOptionLabel({ status, label }: { status: string; label: string }) {
  return (
    <span className="flex items-center gap-1.5">
      <StatusIcon status={status} />
      <span className={statusColorClass(status)}>{label}</span>
    </span>
  )
}

type AlertEvent = {
  id: string
  alertId: string
  type: string
  data: Record<string, unknown> | null
  createdAt: string
}

const EVENT_CONFIG: Record<string, { icon: React.ComponentType<{ className?: string }>; iconClass: string; label: (data: Record<string, unknown>) => string; getIcon?: (data: Record<string, unknown>) => { icon: React.ComponentType<{ className?: string }>; iconClass: string } }> = {
  detected: {
    icon: FaCircleExclamation,
    iconClass: "text-red-500",
    label: EVENT_LABELS.detected,
  },
  status_changed: {
    icon: FaCircleExclamation,
    iconClass: "text-blue-500",
    label: EVENT_LABELS.status_changed,
    getIcon: (data) => {
      const entry = STATUS_ICON_MAP[data.to as string]
      return entry ? { icon: entry.icon, iconClass: entry.className.replace(/h-\S+ w-\S+ /, "") } : { icon: FaCircleExclamation, iconClass: "text-blue-500" }
    },
  },
  ignore_reason_changed: {
    icon: FaCircleExclamation,
    iconClass: "text-blue-500",
    label: EVENT_LABELS.ignore_reason_changed,
  },
  // An unregistered type is dropped silently by the renderer below (labels: lib/alerts/event-text.ts).
  package_changed: {
    icon: GitBranch,
    iconClass: "text-blue-500",
    label: EVENT_LABELS.package_changed,
  },
  identifier_changed: {
    icon: FaCircleExclamation,
    iconClass: "text-blue-500",
    label: EVENT_LABELS.identifier_changed,
  },
  kev_added: {
    icon: AlertTriangle,
    iconClass: "text-red-600",
    label: EVENT_LABELS.kev_added,
  },
  fix_available: {
    icon: CircleCheck,
    iconClass: "text-green-600",
    label: EVENT_LABELS.fix_available,
  },
  cvss_changed: {
    icon: TrendingUp,
    iconClass: "text-orange-500",
    label: EVENT_LABELS.cvss_changed,
  },
  epss_changed: {
    icon: TrendingUp,
    iconClass: "text-blue-500",
    label: EVENT_LABELS.epss_changed,
  },
  severity_changed: {
    icon: TrendingDown,
    iconClass: "text-yellow-600",
    label: EVENT_LABELS.severity_changed,
  },
  notes_saved: {
    icon: Clock,
    iconClass: "text-muted-foreground",
    label: EVENT_LABELS.notes_saved,
  },
  vex_justification_set: {
    icon: ShieldCheck,
    iconClass: "text-muted-foreground",
    label: EVENT_LABELS.vex_justification_set,
  },
  vex_imported: {
    icon: ShieldCheck,
    iconClass: "text-green-600",
    label: EVENT_LABELS.vex_imported,
  },
}

type DependentsResponse = DependentsData & { assetId: string; hasRuntimeFacts: boolean; loadedBy: number }

type DependentsSectionKey = "running" | "direct" | "vulnerable" | "other" | "quiet"

/**
 * The sections of the entry point list, most pressing first. "quiet" holds what does not
 * ship or run (development dependencies, build tools, kernel headers) and metapackages,
 * and starts closed.
 */
const DEPENDENTS_SECTIONS: { key: DependentsSectionKey; title: string; note: string; accent: string }[] = [
  { key: "running", title: "Running", note: "A service had it and this package loaded: it runs the vulnerable code.", accent: "border-l-emerald-500" },
  // The note depends on the kind of package: see directNote.
  { key: "direct", title: "Direct", note: "", accent: "border-l-blue-500" },
  { key: "vulnerable", title: "Vulnerable", note: "Has open alerts of its own.", accent: "border-l-red-500" },
  { key: "other", title: "Other", note: "Nothing depends on it, but it is not marked direct.", accent: "border-l-slate-300 dark:border-l-slate-600" },
  { key: "quiet", title: "Not shipped or not run", note: "Development dependencies, build tools, kernel headers and metapackages.", accent: "border-l-slate-200 dark:border-l-slate-700" },
]

/**
 * What "direct" means for the asset's kind of package. For a language package, the project
 * lists it among its own dependencies. For an OS package, heretix-cli marks as direct what
 * no other installed package depends on: the top of the tree, not necessarily something a
 * person chose to install.
 */
function directNote(os: boolean): string {
  return os ? "Nothing else installed depends on it." : "The project lists it among its own dependencies."
}

function dependentsSectionOf(e: DependentsEntry): DependentsSectionKey {
  if (e.dev || e.notRun || e.meta) return "quiet"
  if (e.running) return "running"
  if (e.direct) return "direct"
  if (e.vulnerable) return "vulnerable"
  return "other"
}

// The cards a section shows before its Show all.
const DEPENDENTS_SHOWN_PER_SECTION = 8

function DependentsTile({ label, value, unit, note, action }: {
  label: string; value: React.ReactNode; unit: string; note?: React.ReactNode
  action?: { label: string; href: string; onClick?: () => void }
}) {
  return (
    <div className="flex flex-col rounded-md border px-4 py-3">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="mt-1 flex items-baseline gap-1.5">
        <span className="text-2xl font-semibold tabular-nums">{value}</span>
        <span className="text-sm text-muted-foreground">{unit}</span>
      </div>
      {note && <div className="mt-1 text-xs text-muted-foreground">{note}</div>}
      {action && (
        <Link
          href={action.href}
          onClick={action.onClick}
          className={cn(buttonVariants({ variant: "outline", size: "xs" }), "mt-2 self-start")}
        >
          {action.label}
        </Link>
      )}
    </div>
  )
}

function DependentsFlag({ children, className, title }: { children: React.ReactNode; className: string; title?: string }) {
  return <Badge variant="outline" title={title} className={`h-5 px-1.5 text-[10px] font-medium ${className}`}>{children}</Badge>
}

/** The path as chips, from the entry point down to the vulnerable package; a long middle folds into "+N". */
function DependentsPath({ path }: { path: string[] }) {
  const [unfolded, setUnfolded] = useState(false)
  const folded = path.length > 4 && !unfolded
  const chip = "rounded border bg-background px-1.5 py-0.5 font-mono text-[11px] break-all"
  const items: React.ReactNode[] = []
  const push = (node: React.ReactNode, key: string) => {
    if (items.length > 0) items.push(<span key={`${key}-arrow`} className="text-muted-foreground">→</span>)
    items.push(node)
  }
  const last = path.length - 1
  const shown = folded ? [0, -1, last - 1, last] : path.map((_, i) => i)
  for (const i of shown) {
    if (i === -1) {
      push(
        <button key="fold" type="button" onClick={() => setUnfolded(true)} className={`${chip} text-muted-foreground hover:bg-muted`} title="Show the whole path">
          +{path.length - 3}
        </button>,
        "fold",
      )
      continue
    }
    push(
      <span key={i} className={i === last ? `${chip} border-red-300 bg-red-50 text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-300` : chip}>
        {path[i]}
      </span>,
      String(i),
    )
  }
  return <div className="flex flex-wrap items-center gap-1">{items}</div>
}

function DependentsEntryCard({ entry, accent, os }: { entry: DependentsEntry; accent: string; os: boolean }) {
  const others = entry.otherPathsCapped
    ? `${entry.otherPaths}+ other paths`
    : entry.otherPaths > 0 ? `${entry.otherPaths.toLocaleString()} other path${entry.otherPaths !== 1 ? "s" : ""}` : null
  return (
    <li className={`rounded-md border border-l-4 ${accent} px-3 py-2.5 space-y-1.5`}>
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="text-sm font-medium break-all">{entry.name}</span>
        <span className="font-mono text-xs text-muted-foreground">{entry.version}</span>
        <span className="flex-1" />
        {entry.running && <DependentsFlag className="border-emerald-300 text-emerald-800 dark:border-emerald-800 dark:text-emerald-300">Running</DependentsFlag>}
        {entry.direct && <DependentsFlag title={directNote(os)} className="border-blue-300 text-blue-800 dark:border-blue-800 dark:text-blue-300">Direct</DependentsFlag>}
        {entry.vulnerable && <DependentsFlag className="border-red-300 text-red-800 dark:border-red-900 dark:text-red-300">Vulnerable</DependentsFlag>}
        {entry.dev && <DependentsFlag className="text-muted-foreground">Dev</DependentsFlag>}
        {entry.notRun && <DependentsFlag className="text-muted-foreground">Not run</DependentsFlag>}
        {entry.meta && <DependentsFlag className="text-muted-foreground">Metapackage</DependentsFlag>}
      </div>
      {entry.services.length > 0 && (
        <div className="text-xs text-emerald-800 dark:text-emerald-300 break-all">
          Runs in {entry.services.slice(0, 3).join(", ")}{entry.services.length > 3 ? ` and ${entry.services.length - 3} more` : ""}
        </div>
      )}
      {entry.packages.length > 1 && (
        <div className="flex flex-wrap gap-1">
          {entry.packages.map((p) => (
            <span key={p.name} className="rounded bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">{p.name}</span>
          ))}
        </div>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <DependentsPath path={entry.path} />
        {others && <span className="text-[11px] text-muted-foreground whitespace-nowrap tabular-nums">{others}</span>}
      </div>
    </li>
  )
}

function DependentsSection({ section, entries, filtering, os }: {
  section: (typeof DEPENDENTS_SECTIONS)[number]; entries: DependentsEntry[]; filtering: boolean; os: boolean
}) {
  const [open, setOpen] = useState(section.key !== "quiet")
  const [showAll, setShowAll] = useState(false)
  const isOpen = open || filtering
  const shown = showAll || filtering ? entries : entries.slice(0, DEPENDENTS_SHOWN_PER_SECTION)
  return (
    <section className="space-y-2">
      <button type="button" onClick={() => setOpen((v) => !v)} className="flex w-full items-baseline gap-2 text-left">
        {isOpen ? <ChevronDown className="h-4 w-4 shrink-0 self-center" /> : <ChevronRight className="h-4 w-4 shrink-0 self-center" />}
        <span className="text-sm font-semibold">{section.title}</span>
        <span className="text-sm tabular-nums text-muted-foreground">{entries.length}</span>
        <span className="text-xs text-muted-foreground">{section.key === "direct" ? directNote(os) : section.note}</span>
      </button>
      {isOpen && (
        <>
          <ul className="space-y-2">
            {shown.map((e) => <DependentsEntryCard key={e.key} entry={e} accent={section.accent} os={os} />)}
          </ul>
          {!showAll && !filtering && entries.length > DEPENDENTS_SHOWN_PER_SECTION && (
            <button type="button" onClick={() => setShowAll(true)} className="text-xs text-primary underline-offset-4 hover:underline">
              Show all {entries.length}
            </button>
          )}
        </>
      )}
    </section>
  )
}

function DependentsNote({ children }: { children: React.ReactNode }) {
  return <div className="rounded-md border bg-muted/30 px-4 py-6 text-center text-sm text-muted-foreground">{children}</div>
}

// onNavigate closes the sheet: a link to the asset page opened from that same page would
// otherwise leave the sheet open over it.
function AlertDependentsTab({ alertId, open, onNavigate }: { alertId: string; open: boolean; onNavigate: () => void }) {
  const [data, setData] = useState<DependentsResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [filter, setFilter] = useState("")

  useEffect(() => {
    if (!open) return
    setLoading(true)
    setFilter("")
    fetch(`/api/alerts/${alertId}/dependents`)
      .then((r) => r.json())
      .then((d: DependentsResponse) => setData(d))
      .catch(() => setData(null))
      .finally(() => setLoading(false))
  }, [open, alertId])

  if (loading) return <DetailSkeleton />
  if (!data) return null

  if (!data.hasDepsData) {
    return (
      <DependentsNote>
        <p>This asset&apos;s SBOM carries no dependency relationships, so what brings this package in is not known.</p>
        <p className="mt-1 text-xs">Some sources record none, such as a jar read on its own.</p>
      </DependentsNote>
    )
  }
  if (!data.target) return <DependentsNote>The package is no longer in this asset&apos;s package list.</DependentsNote>

  const { target, entries } = data
  const assetUrl = `/assets/${data.assetId}`
  const graphUrl = `${assetUrl}?tab=graph&focus=${encodeURIComponent(target.graphId)}`
  const throughOthers = data.dependents - data.directDependents
  const query = filter.trim().toLowerCase()
  const matching = query
    ? entries.filter((e) => e.name.toLowerCase().includes(query) || e.packages.some((p) => p.name.toLowerCase().includes(query)))
    : entries
  const running = entries.filter((e) => dependentsSectionOf(e) === "running").length
  const direct = entries.filter((e) => e.direct).length
  const showServices = data.hasRuntimeFacts && data.loadedBy > 0
  // OS packages are keyed by source package ("src:openssl"), as on the Dependency Graph.
  const os = target.graphId.startsWith("src:")

  return (
    <div className="space-y-5">
      <div className="min-w-0">
        <div className="text-base font-semibold break-all">
          {target.name} <span className="font-mono text-sm font-normal text-muted-foreground">{target.version}</span>
        </div>
        {target.sourcePackage && target.sourcePackage !== target.name && (
          <div className="text-xs text-muted-foreground">Source package {target.sourcePackage}</div>
        )}
      </div>

      <div className={`grid gap-3 ${showServices ? "sm:grid-cols-3" : "sm:grid-cols-2"}`}>
        <DependentsTile label="Depend on it" value={data.dependents.toLocaleString()} unit={data.dependents === 1 ? "package" : "packages"}
          note={data.dependents === 0
            ? (target.direct ? "Installed directly; nothing depends on it." : "Nothing in this asset depends on it.")
            : `${data.directDependents.toLocaleString()} directly, ${throughOthers.toLocaleString()} through others`}
          action={data.dependents > 0 ? { label: "Open in Dependency Graph", href: graphUrl, onClick: onNavigate } : undefined} />
        <DependentsTile label="Brought in by" value={entries.length} unit={entries.length === 1 ? "entry point" : "entry points"}
          note={entries.length > 0 ? <><span className="text-emerald-700 dark:text-emerald-400">{running} running</span>, {direct} direct</> : undefined} />
        {showServices && (
          <DependentsTile label="Loaded by" value={data.loadedBy} unit={data.loadedBy === 1 ? "service" : "services"}
            note="with this package loaded"
            action={{ label: "Open Services tab", href: `${assetUrl}?tab=services`, onClick: onNavigate }} />
        )}
      </div>

      {entries.length > 0 && (
        <div className="space-y-4">
          {entries.length > 10 && (
            <input
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              placeholder="Filter entry points"
              className="h-8 w-full max-w-xs rounded-md border bg-background px-2.5 text-sm"
            />
          )}
          {DEPENDENTS_SECTIONS.map((section) => {
            const list = matching.filter((e) => dependentsSectionOf(e) === section.key)
            if (list.length === 0) return null
            return <DependentsSection key={section.key} section={section} entries={list} filtering={!!query} os={os} />
          })}
          {query && matching.length === 0 && <p className="text-sm text-muted-foreground">No entry point matches.</p>}
        </div>
      )}
    </div>
  )
}

function AlertTimelineTab({ alertId, open, refreshKey }: { alertId: string; open: boolean; refreshKey: number }) {
  const [events, setEvents] = useState<AlertEvent[]>([])
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (!open) return
    setLoading(true)
    fetch(`/api/alerts/${alertId}/events`)
      .then((r) => r.json())
      .then((data) => setEvents(Array.isArray(data) ? data : []))
      .catch(() => {})
      .finally(() => setLoading(false))
  }, [open, alertId, refreshKey])

  if (loading) return <DetailSkeleton />

  if (events.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center h-32 gap-2 text-muted-foreground">
        <History className="h-6 w-6" />
        <p className="text-sm">No history yet</p>
      </div>
    )
  }

  return (
    <div>
      {events.map((event, index) => {
        const config = EVENT_CONFIG[event.type]
        if (!config) return null
        const resolved = config.getIcon ? config.getIcon(event.data ?? {}) : { icon: config.icon, iconClass: config.iconClass }
        const Icon = resolved.icon
        const isLast = index === events.length - 1
        return (
          <div key={event.id} className="flex gap-3">
            <div className="flex flex-col items-center">
              <div className="rounded-full border-2 border-border bg-background p-1 shrink-0">
                <Icon className={`h-3.5 w-3.5 ${resolved.iconClass}`} />
              </div>
              {!isLast && <div className="w-px flex-1 bg-border my-1" />}
            </div>
            <div className={`pt-0.5 ${isLast ? "" : "pb-6"}`}>
              <p className="text-sm font-medium">{config.label(event.data ?? {})}</p>
              <p className="text-xs text-muted-foreground mt-0.5" suppressHydrationWarning>
                {new Date(event.createdAt).toLocaleString()}
              </p>
              {event.type === "detected" && (
                <div className="flex items-center gap-1.5 mt-1">
                  <SeverityBadge
                    score={event.data?.cvssScore != null ? event.data.cvssScore as number : null}
                    severity={event.data?.severity != null ? String(event.data.severity) : null}
                  />
                  {!!event.data?.severity && (
                    <span className="text-xs text-muted-foreground capitalize">{String(event.data.severity)}</span>
                  )}
                </div>
              )}
              {event.type === "status_changed" && (
                <div className="flex flex-wrap items-center gap-1.5 mt-0.5">
                  {!!event.data?.userName && (
                    <UserBadge name={String(event.data.userName)} />
                  )}
                  {isIgnoreReason(event.data?.ignoreReason) && (
                    <p className="text-xs text-muted-foreground">{IGNORE_REASONS[event.data.ignoreReason]}</p>
                  )}
                  {!!event.data?.reason && (() => {
                    const text = String(event.data.reason)
                    const prefix = "Auto-resolved:"
                    const isAutoResolved = text.startsWith(prefix)
                    return (
                      <>
                        {isAutoResolved && (
                          <Badge variant="outline" className="text-xs px-1.5 py-0 text-green-600 border-green-600/40">
                            Auto-resolved
                          </Badge>
                        )}
                        <p className="text-xs">{isAutoResolved ? text.slice(prefix.length).trim() : text}</p>
                      </>
                    )
                  })()}
                </div>
              )}
              {event.type === "notes_saved" && (
                <div className="mt-1 space-y-1">
                  {!!event.data?.userName && (
                    <UserBadge name={String(event.data.userName)} />
                  )}
                  {!!event.data?.notes && (
                    <div className="border-l-2 border-border pl-2 py-0.5 bg-muted/40 rounded-sm">
                      <p className="text-xs whitespace-pre-wrap line-clamp-3">{String(event.data.notes)}</p>
                    </div>
                  )}
                </div>
              )}
              {event.type === "vex_justification_set" && (
                <div className="mt-1 space-y-1">
                  {!!event.data?.userName && (
                    <UserBadge name={String(event.data.userName)} />
                  )}
                  {!!event.data?.justification && (
                    <div className="border-l-2 border-border pl-2 py-0.5 bg-muted/40 rounded-sm">
                      <p className="text-xs">{VEX_JUSTIFICATION_LABELS[String(event.data.justification)] ?? String(event.data.justification)}</p>
                    </div>
                  )}
                </div>
              )}
              {event.type === "vex_imported" && (!!event.data?.userName || !!event.data?.justification) && (
                <div className="flex flex-wrap items-center gap-1.5 mt-0.5">
                  {!!event.data?.userName && (
                    <UserBadge name={String(event.data.userName)} />
                  )}
                  {!!event.data?.justification && (
                    <p className="text-xs text-muted-foreground">
                      {VEX_JUSTIFICATION_LABELS[String(event.data.justification)] ?? String(event.data.justification)}
                    </p>
                  )}
                </div>
              )}
            </div>
          </div>
        )
      })}
    </div>
  )
}

type ChatMsg = { id: string; role: string; content: string; createdAt: string }

function AlertAiChatTab({ alertId, open, aiEnabled }: { alertId: string; open: boolean; aiEnabled: boolean }) {
  const [messages, setMessages] = useState<ChatMsg[]>([])
  const [loading, setLoading] = useState(false)
  const [sending, setSending] = useState(false)
  const [input, setInput] = useState("")
  const [error, setError] = useState("")
  const bottomRef = useRef<HTMLDivElement>(null)
  // Asked before the first analysis is requested: it spends the API key's tokens, so it
  // never starts on its own just because the tab was opened.
  const [confirming, setConfirming] = useState(false)
  const [clearing, setClearing] = useState(false)
  const [clearBusy, setClearBusy] = useState(false)

  async function sendMessage(text?: string) {
    setSending(true)
    setError("")
    if (text) {
      setMessages((prev) => [...prev, { id: `local-${Date.now()}`, role: "user", content: text, createdAt: new Date().toISOString() }])
    }
    try {
      const res = await fetch(`/api/alerts/${alertId}/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: text }),
      })
      const data = await res.json()
      if (!res.ok) throw new Error(data.error || "Request failed")
      setMessages((prev) => [...prev, data])
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed")
    } finally {
      setSending(false)
    }
  }

  async function clearConversation() {
    setClearBusy(true)
    setError("")
    try {
      const res = await fetch(`/api/alerts/${alertId}/chat`, { method: "DELETE" })
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || "Request failed")
      setMessages([])
      setClearing(false)
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed")
      setClearing(false)
    } finally {
      setClearBusy(false)
    }
  }

  useEffect(() => {
    if (!open || !aiEnabled) return
    setMessages([])
    setError("")
    setConfirming(false)
    setLoading(true)
    fetch(`/api/alerts/${alertId}/chat`)
      .then((r) => r.json())
      .then(async (data: ChatMsg[]) => {
        const list = Array.isArray(data) ? data : []
        setMessages(list)
        if (list.length === 0) setConfirming(true)
      })
      .catch(() => setError("Failed to load conversation"))
      .finally(() => setLoading(false))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, alertId, aiEnabled])

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" })
  }, [messages])

  function handleSend() {
    if (!input.trim() || sending) return
    const text = input.trim()
    setInput("")
    sendMessage(text)
  }

  if (!aiEnabled) {
    return (
      <div className="flex flex-col items-center justify-center h-32 gap-2 text-muted-foreground">
        <Sparkles className="h-6 w-6" />
        <p className="text-sm">AI Assistant is not enabled.</p>
        <p className="text-xs opacity-70">Configure it in Settings → AI.</p>
      </div>
    )
  }

  if (loading && messages.length === 0) return <DetailSkeleton />

  const confirmDialog = (
    <Dialog open={confirming} onOpenChange={setConfirming}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Analyze this alert with AI?</DialogTitle>
          <DialogDescription>
            This sends the alert&apos;s details (package, CVSS, EPSS, KEV, asset name and tags, and how the same
            vulnerability was handled on other assets) to the Anthropic API and uses your API key&apos;s tokens.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={() => setConfirming(false)}>Not now</Button>
          <Button onClick={() => { setConfirming(false); sendMessage(undefined) }}>Analyze</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )

  const clearDialog = (
    <Dialog open={clearing} onOpenChange={setClearing}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Clear this conversation?</DialogTitle>
          <DialogDescription>
            This deletes every message of this alert&apos;s AI Insight conversation for all users. It cannot be undone.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={() => setClearing(false)} disabled={clearBusy}>Cancel</Button>
          <Button variant="destructive" onClick={clearConversation} disabled={clearBusy}>{clearBusy ? "Clearing..." : "Clear"}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )

  return (
    <div className="flex flex-col h-full min-h-0">
      {confirmDialog}
      {clearDialog}
      <div className="flex-1 overflow-y-auto space-y-3 pr-1">
        {messages.length === 0 && !sending && (
          <div className="flex flex-col items-center justify-center h-32 gap-3 text-muted-foreground">
            <Sparkles className="h-6 w-6" />
            <p className="text-sm">No analysis yet.</p>
            <Button size="sm" onClick={() => setConfirming(true)}>Analyze with AI</Button>
          </div>
        )}
        {messages.map((m) => (
          <div key={m.id} className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}>
            <div className={`max-w-[85%] rounded-lg px-3 py-2 text-sm whitespace-pre-wrap ${m.role === "user" ? "bg-primary text-primary-foreground" : "bg-muted"}`}>
              {m.content}
            </div>
          </div>
        ))}
        {sending && (
          <div className="flex justify-start">
            <div className="max-w-[85%] rounded-lg px-3 py-2 text-sm bg-muted text-muted-foreground">Thinking…</div>
          </div>
        )}
        <div ref={bottomRef} />
      </div>
      {error && <p className="text-sm text-destructive mt-2">{error}</p>}
      <div className="flex items-end gap-2 pt-3 mt-2 border-t">
        <Textarea
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault()
              handleSend()
            }
          }}
          placeholder="Ask a follow-up question..."
          className="min-h-9 resize-none"
          rows={1}
        />
        <Button onClick={handleSend} disabled={sending || !input.trim()}>Send</Button>
      </div>
      <div className="flex items-center justify-between mt-1.5">
        <p className="text-[11px] text-muted-foreground">AI-generated: verify before relying on it.</p>
        {messages.length > 0 && (
          <Button variant="ghost" size="sm" className="h-6 px-2 text-[11px] text-muted-foreground" onClick={() => setClearing(true)} disabled={sending}>
            Clear conversation
          </Button>
        )}
      </div>
    </div>
  )
}

export function AlertDetailSheet({
  alert,
  group,
  open,
  onOpenChange,
  onStatusChange: notifyStatusChange,
}: {
  alert: SheetAlert | null
  // Sibling binary packages the Alerts table collapsed this row's finding
  // into (e.g. binutils's eight packages, alert itself included). A status, an
  // ignore decision and notes set here go to all of them, as the row's own
  // status select does: the row stands for the whole finding.
  // Members share packageVersion (it is part of the grouping key).
  group?: { sourcePackage: string; members: GroupMember[] }
  open: boolean
  onOpenChange: (v: boolean) => void
  onStatusChange: (alertId: string, status: string) => void
}) {
  const router = useRouter()
  const [status, setStatus] = useState(alert?.status ?? "open")
  const [notes, setNotes] = useState(alert?.notes ?? "")
  const [vexJustification, setVexJustification] = useState(alert?.vexJustification ?? "")
  const [ignoreReason, setIgnoreReason] = useState(alert?.ignoreReason ?? "")
  // The reason as stored, to tell whether saving records a change (and so the comment with it).
  const [savedIgnoreReason, setSavedIgnoreReason] = useState(alert?.ignoreReason ?? "")
  // Why the alert is set aside, recorded on the timeline with the change, as the Remediation tab's memo is.
  // The box shows the comment recorded with the ignore decision that stands, until it is edited.
  const [ignoreComment, setIgnoreComment] = useState("")
  const [savedComment, setSavedComment] = useState("")
  const [pendingIgnore, setPendingIgnore] = useState(false)
  const [savingNotes, setSavingNotes] = useState(false)
  const [savingStatus, setSavingStatus] = useState(false)
  const [vulnDetail, setVulnDetail] = useState<VulnDetail | null>(null)
  const [loadingDetail, setLoadingDetail] = useState(false)
  const [fetchError, setFetchError] = useState(false)
  const [timelineKey, setTimelineKey] = useState(0)
  const [slaEnabled, setSlaEnabled] = useState(true)
  const [aiEnabled, setAiEnabled] = useState(false)
  const [vexSuggestions, setVexSuggestions] = useState<VexSuggestion[]>([])
  // Tagged with the alert it was fetched for, so switching alerts never shows
  // the previous one's tags while the next request is in flight.
  const [fetchedTags, setFetchedTags] = useState<{ alertId: string; tags: AlertTags | null } | null>(null)
  // When a scan first found the alert no longer reported by heretix-api, if it is
  // waiting out the grace period before being auto-resolved. Read from the alert
  // itself because not every list that opens this sheet carries the field.
  // Its BOD 26-04 timeline and what that follows come with it, for the same reason.
  const [fetchedMissing, setFetchedMissing] = useState<{ alertId: string; missingSince: string | null; bod: BodTimelineAlert | null } | null>(null)
  // Package tags of each group member, by member alert id. Package tags are
  // keyed by package name, so siblings can differ from the alert's own.
  const [fetchedMemberTags, setFetchedMemberTags] = useState<{ alertId: string; byId: Record<string, AlertTag[]> } | null>(null)

  // The alert on screen when a request comes back: another may have been opened meanwhile,
  // and the answer is not about that one.
  const shownAlertId = useRef(alert?.id)
  useEffect(() => { shownAlertId.current = alert?.id }, [alert?.id])

  useEffect(() => {
    if (alert) {
      setStatus(alert.status)
      setNotes(alert.notes ?? "")
      setVexJustification(alert.vexJustification ?? "")
      setIgnoreReason(alert.ignoreReason ?? "")
      setSavedIgnoreReason(alert.ignoreReason ?? "")
      setIgnoreComment("")
      setSavedComment("")
      // Anything already stored as ignored was saved with a reason.
      setPendingIgnore(false)
    }
    // Reset editable fields only when switching to a different alert, not on
    // every metadata refresh of the same one (which would wipe in-progress edits).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [alert?.id])

  useEffect(() => {
    if (alert) {
      setStatus(alert.status)
    }
    // Same reasoning: only re-sync when status itself changes, not on other
    // metadata-refresh-driven updates to the alert object.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [alert?.status])

  useEffect(() => {
    if (!open || !alert) return
    setVulnDetail(null)
    setFetchError(false)
    setLoadingDetail(true)
    fetch(`/api/search?id=${encodeURIComponent(alert.externalId)}`)
      .then((r) => {
        if (!r.ok) throw new Error("API error")
        return r.json()
      })
      .then((data) => setVulnDetail(data.results?.[0] ?? null))
      .catch(() => setFetchError(true))
      .finally(() => setLoadingDetail(false))
    // Keyed by id, not the alert object, so a metadata refresh doesn't
    // trigger a redundant re-fetch of the same vuln detail.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, alert?.id])

  useEffect(() => {
    if (!open) return
    fetch("/api/settings/sla")
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => setSlaEnabled(data?.slaEnabled ?? true))
      .catch(() => setSlaEnabled(true))
    fetch("/api/settings")
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => setAiEnabled(data?.AI_ENABLED === "true"))
      .catch(() => setAiEnabled(false))
  }, [open])

  useEffect(() => {
    if (!open || !alert) {
      setVexSuggestions([])
      return
    }
    fetch(`/api/alerts/${alert.id}/vex-suggestions`)
      .then((r) => (r.ok ? r.json() : []))
      .then((data) => setVexSuggestions(Array.isArray(data) ? data : []))
      .catch(() => setVexSuggestions([]))
    // Same reasoning: keyed by id, not the alert object, so a metadata
    // refresh doesn't trigger a redundant re-fetch.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, alert?.id, vexJustification])

  useEffect(() => {
    if (!open || !alert) return
    const alertId = alert.id
    let cancelled = false
    fetch(`/api/alerts/${alertId}/tags`)
      .then((r) => (r.ok ? r.json() : null))
      .catch(() => null)
      .then((tags: AlertTags | null) => { if (!cancelled) setFetchedTags({ alertId, tags }) })
    const siblings = group?.members.filter(m => m.id !== alertId) ?? []
    if (siblings.length > 0) {
      Promise.all(siblings.map(m =>
        fetch(`/api/alerts/${m.id}/tags`)
          .then((r) => (r.ok ? r.json() : null))
          .catch(() => null)
          .then((tags: AlertTags | null) => [m.id, tags?.packageTags ?? []] as const)
      )).then(entries => { if (!cancelled) setFetchedMemberTags({ alertId, byId: Object.fromEntries(entries) }) })
    }
    return () => { cancelled = true }
    // Same reasoning: keyed by id, not the alert object.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, alert?.id])

  useEffect(() => {
    if (!open || !alert) return
    const alertId = alert.id
    let cancelled = false
    fetch(`/api/alerts/${alertId}`)
      .then((r) => (r.ok ? r.json() : null))
      .catch(() => null)
      .then((a: ({ missingSince?: string | null } & BodTimelineAlert) | null) => {
        if (!cancelled) setFetchedMissing({ alertId, missingSince: a?.missingSince ?? null, bod: a })
      })
    return () => { cancelled = true }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, alert?.id])

  // The comment recorded with the ignore decision that stands: the reason on the latest event that
  // set the alert aside or changed why (none when that event carries none).
  useEffect(() => {
    if (!open || !alert || alert.status !== "ignored") return
    let cancelled = false
    const alertId = alert.id
    fetch(`/api/alerts/${alertId}/events`)
      .then((r) => (r.ok ? r.json() : []))
      .then((events: { type: string; data: { to?: string; reason?: unknown } | null }[]) => {
        if (cancelled || !Array.isArray(events)) return
        const decision = events.findLast((e) =>
          e.type === "ignore_reason_changed" ||
          ((e.type === "status_changed" || e.type === "vex_imported") && e.data?.to === "ignored"))
        const comment = typeof decision?.data?.reason === "string" ? decision.data.reason : ""
        setSavedComment(comment)
        // Left alone when something has been typed meanwhile.
        setIgnoreComment((typed) => (typed === "" ? comment : typed))
      })
      .catch(() => {})
    return () => { cancelled = true }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, alert?.id])

  const ignoreComplete =
    isIgnoreReason(ignoreReason) && (ignoreReason !== "not_affected" || !!vexJustification)
  // A comment is recorded with a change of status or reason; an edited one with neither has nothing to attach it to.
  const commentUnrecorded = ignoreComment.trim() !== savedComment.trim() && !pendingIgnore && ignoreReason === savedIgnoreReason

  /**
   * Send a decision to every alert of the row. True when the alert on screen took it; the others
   * that did not are told in a toast, and the list keeps showing them as they are.
   */
  async function sendToGroup(alertId: string, body: Record<string, unknown> & { status: string }, failed: string): Promise<boolean> {
    const ids = groupAlertIds(alertId, group?.members)
    setSavingStatus(true)
    const { changed, error } = await sendAlertChange(ids, body)
    setSavingStatus(false)
    if (error) toastError(statusFailureText(ids.length, changed.length, error, failed))
    for (const id of changed) notifyStatusChange(id, body.status)
    return changed.includes(alertId)
  }

  async function onStatusChange(value: string | null) {
    if (!alert || !value) return
    const alertId = alert.id
    const before = { status, pendingIgnore }
    setStatus(value)

    // Hold the change until a reason is recorded: an ignore without one drops
    // out of the VEX export with nothing left to find it by.
    if (value === "ignored") {
      setPendingIgnore(true)
      return
    }

    setPendingIgnore(false)
    if (!await sendToGroup(alertId, { status: value }, "Status not updated")) {
      if (shownAlertId.current === alertId) {
        setStatus(before.status)
        setPendingIgnore(before.pendingIgnore)
      }
      return
    }
    if (shownAlertId.current !== alertId) return
    setIgnoreReason("")
    setSavedIgnoreReason("")
    setIgnoreComment("")
    setSavedComment("")
    setVexJustification("")
    setTimelineKey((k) => k + 1)
  }

  function onChangeIgnoreReason(value: string | null) {
    setIgnoreReason(value ?? "")
    // A justification only applies to not_affected.
    if (value !== "not_affected") setVexJustification("")
  }

  async function onSaveIgnore() {
    if (!alert || !ignoreComplete || commentUnrecorded) return
    const alertId = alert.id
    const saved = await sendToGroup(alertId, {
      status: "ignored",
      ignoreReason,
      vexJustification: ignoreReason === "not_affected" ? vexJustification : null,
      comment: ignoreComment,
    }, "Not saved")
    // What was entered stays in the form, to be saved again.
    if (!saved) return
    if (shownAlertId.current === alertId) {
      setPendingIgnore(false)
      setSavedIgnoreReason(ignoreReason)
      // Kept in the box: it is now the comment of the decision that stands.
      setIgnoreComment(ignoreComment.trim())
      setSavedComment(ignoreComment.trim())
      setTimelineKey((k) => k + 1)
    }
    router.refresh()
  }

  /**
   * Reuse a judgment recorded on another asset. Adopting it means concluding the
   * alert is not exploitable here, so the status moves to `ignored` alongside it.
   */
  async function onApplyVexSuggestion(reason: string, justification: string | null) {
    if (!alert) return
    const alertId = alert.id
    if (!await sendToGroup(alertId, { status: "ignored", ignoreReason: reason, vexJustification: justification }, "Not saved")) return
    if (shownAlertId.current === alertId) {
      setStatus("ignored")
      setIgnoreReason(reason)
      setSavedIgnoreReason(reason)
      // Adopted without a comment: the event records none.
      setIgnoreComment("")
      setSavedComment("")
      setVexJustification(justification ?? "")
      setPendingIgnore(false)
      setTimelineKey((k) => k + 1)
    }
    router.refresh()
  }

  async function onSaveNotes() {
    if (!alert) return
    const ids = notesAlertIds(alert, group?.members)
    setSavingNotes(true)
    const { changed, error } = await sendAlertChange(ids, { notes })
    setSavingNotes(false)
    if (error) toastError(statusFailureText(ids.length, changed.length, error, "Notes not saved"))
    if (changed.length === 0) return
    setTimelineKey((k) => k + 1)
    router.refresh()
  }

  if (!alert) return null

  const assetLabel = alert.asset.name || alert.asset.hostname
  const alertTags = fetchedTags?.alertId === alert.id ? fetchedTags.tags : null
  const missingSince = fetchedMissing?.alertId === alert.id && fetchedMissing.missingSince
    ? new Date(fetchedMissing.missingSince)
    : null
  const bod = fetchedMissing?.alertId === alert.id ? fetchedMissing.bod : null
  const grouped = group && group.members.length > 1 ? group : null
  const ownNotes = grouped ? grouped.members.length - notesAlertIds(alert, grouped.members).length : 0
  const memberTags = (memberId: string) =>
    memberId === alert.id
      ? alertTags?.packageTags
      : fetchedMemberTags?.alertId === alert.id ? fetchedMemberTags.byId[memberId] : undefined

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="w-[80vw] sm:max-w-4xl flex flex-col p-0">
        <SheetHeader className="px-6 pt-6 pb-4 border-b">
          <SheetTitle className="font-mono text-sm">{alert.externalId}</SheetTitle>
          <SheetDescription className="flex items-center gap-2">
            {alert.packageName} {alert.packageVersion}
            <Badge variant="secondary" className="text-xs font-normal">{alert.ecosystem || "Product"}</Badge>
          </SheetDescription>
        </SheetHeader>

        <Tabs defaultValue="overview" className="flex flex-col flex-1 min-h-0">
          <TabsList className="mx-6 mt-3 mb-0 w-fit">
            <TabsTrigger value="overview">Overview</TabsTrigger>
            <TabsTrigger value="nvd">NVD</TabsTrigger>
            {(vulnDetail?.osvVulnerabilities?.length ?? 0) > 0 && (
              <TabsTrigger value="osv">OSV</TabsTrigger>
            )}
            {(vulnDetail?.advisoryVulnerabilities?.length ?? 0) > 0 && (
              <TabsTrigger value="advisory">Advisory</TabsTrigger>
            )}
            {hasCnaData(vulnDetail) && (
              <TabsTrigger value="cna">CNA</TabsTrigger>
            )}
            <TabsTrigger value="dependents">Dependents</TabsTrigger>
            <TabsTrigger value="timeline">Timeline</TabsTrigger>
            {aiEnabled && (
              <TabsTrigger value="ai" className="flex items-center gap-1">
                <Sparkles className="h-3.5 w-3.5" /> AI Insight
              </TabsTrigger>
            )}
          </TabsList>

          <TabsContent value="overview" className="flex-1 overflow-y-auto px-6 py-4 space-y-6">
            {/* Vulnerability */}
            <section className="space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Vulnerability</h3>
              <div className="space-y-2 text-sm">
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">CVSS</span>
                  <div className="flex items-center gap-2">
                    <SeverityBadge score={alert.cvssScore} severity={alert.severity} />
                    {/* The version says which scale the colour is on: a v2 10.0 is High. */}
                    {alert.cvssVector && (
                      <span className="text-xs text-muted-foreground">CVSS {cvssVersionLabel(alert.cvssVector)}</span>
                    )}
                    {alert.cvssVector && <CvssVectorTooltip vector={alert.cvssVector} />}
                  </div>
                </div>
                {alert.component && (
                  <div className="flex items-center gap-2">
                    <span className="w-28 text-muted-foreground shrink-0">Component</span>
                    <span>
                      {alert.component}
                      <span className="text-muted-foreground text-xs ml-2">(the part of the product the vendor says this CVE is in)</span>
                    </span>
                  </div>
                )}
                {alert.distroPriority && (
                  <div className="flex items-center gap-2">
                    <span className="w-28 text-muted-foreground shrink-0">Distro Rating</span>
                    <span>
                      {distroPriorityLabel(alert.ecosystem, alert.distroPriority)}
                      <span className="text-muted-foreground text-xs ml-2">
                        {alert.ecosystem === "advisory" ? "(the vendor's own rating for this product)" : "(the distro's own rating for this package)"}
                      </span>
                    </span>
                  </div>
                )}
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">EPSS</span>
                  <span className="tabular-nums">
                    {alert.epssScore != null ? alert.epssScore.toFixed(3) : "n/a"}
                    {alert.epssPercentile != null && (
                      <span className="text-muted-foreground ml-1">({(alert.epssPercentile * 100).toFixed(1)}%ile)</span>
                    )}
                  </span>
                </div>
                {alert.isKev && (
                  <div className="flex items-center gap-2">
                    <span className="w-28 text-muted-foreground shrink-0">KEV</span>
                    <span className="flex items-center gap-1 text-red-600 font-medium">
                      <FaTriangleExclamation className="h-3.5 w-3.5" /> Known Exploited (CISA KEV)
                    </span>
                  </div>
                )}
                {alert.externalId.startsWith("MAL-") && (
                  <div className="flex items-center gap-2">
                    <span className="w-28 text-muted-foreground shrink-0">Malware</span>
                    <span className="flex items-center gap-1 text-red-600 font-medium">
                      <FaVirus className="h-3.5 w-3.5" /> Malicious Package (ossf/malicious-packages)
                    </span>
                  </div>
                )}
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Sources</span>
                  <div className="flex flex-wrap items-center gap-1">
                    {alert.sources.map(s => (
                      <Badge key={s} variant="outline" className="capitalize">{s.toUpperCase()}</Badge>
                    ))}
                    {borrowedFixStatusNote(alert.ecosystem, alert.sources) && (
                      <span className="text-muted-foreground text-xs ml-1">({borrowedFixStatusNote(alert.ecosystem, alert.sources)})</span>
                    )}
                  </div>
                </div>
                <AffectedModules detail={vulnDetail} />
                {alert.summary && (
                  <div className="flex gap-2">
                    <span className="w-28 text-muted-foreground shrink-0">Summary</span>
                    <span className="text-xs leading-relaxed">{alert.summary}</span>
                  </div>
                )}
              </div>
            </section>

            <Workarounds
              detail={vulnDetail}
              alert={{ ecosystem: alert.ecosystem, packageName: alert.packageName, sourcePackage: alert.sourcePackage ?? group?.sourcePackage }}
            />

            {/* Affected Package */}
            <section className="space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Affected Package</h3>
              <div className="space-y-2 text-sm">
                {grouped ? (
                  <>
                    <div className="flex items-center gap-2">
                      <span className="w-28 text-muted-foreground shrink-0">Source</span>
                      <span className="font-medium">{grouped.sourcePackage}</span>
                    </div>
                    <div className="flex items-start gap-2">
                      <span className="w-28 text-muted-foreground shrink-0">Packages ({grouped.members.length})</span>
                      <ul className="space-y-1">
                        {grouped.members.map(m => {
                          const tags = memberTags(m.id)
                          return (
                            <li key={m.id} className="flex flex-wrap items-center gap-2">
                              <span className="font-medium">{m.packageName}</span>
                              {tags && tags.length > 0 && <TagList tags={tags} />}
                            </li>
                          )
                        })}
                      </ul>
                    </div>
                  </>
                ) : (
                  <>
                    {alert.sourcePackage && (
                      <div className="flex items-center gap-2">
                        <span className="w-28 text-muted-foreground shrink-0">Source</span>
                        <span className="font-medium">{alert.sourcePackage}</span>
                      </div>
                    )}
                    <div className="flex items-center gap-2">
                      <span className="w-28 text-muted-foreground shrink-0">Package</span>
                      <span className="font-medium">{alert.packageName}</span>
                    </div>
                  </>
                )}
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Version</span>
                  <span className="font-mono text-xs">{alert.packageVersion}</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Ecosystem</span>
                  <span>{alert.ecosystem || "Product"}</span>
                </div>
                {/* A grouped alert shows package tags per member above instead:
                    one Tags row under several packages would read as covering them all. */}
                {!grouped && (
                  <div className="flex items-center gap-2">
                    <span className="w-28 text-muted-foreground shrink-0">Tags</span>
                    <TagList tags={alertTags?.packageTags} />
                  </div>
                )}
                {alert.approximateMatch && (
                  <div className="flex items-center gap-2">
                    <span className="w-28 text-muted-foreground shrink-0">Match</span>
                    <span className="flex items-center gap-1 text-muted-foreground text-xs">
                      <CircleHelp className="h-3.5 w-3.5" /> Approximate (version could not be precisely compared)
                    </span>
                  </div>
                )}
                {alert.fixedVersion && (
                  <div className="flex items-center gap-2">
                    <span className="w-28 text-muted-foreground shrink-0">Fixed in</span>
                    <span className="font-mono text-xs font-semibold text-green-700 dark:text-green-400">{alert.fixedVersion}</span>
                  </div>
                )}
                <FixSourceRow alert={alert} />
                {/* Can appear next to "Fixed in" when Red Hat's OVAL and VEX feeds
                    disagree; both are shown as published. */}
                {alert.fixStatus && (
                  <div className="flex items-center gap-2">
                    <span className="w-28 text-muted-foreground shrink-0">Fix Status</span>
                    <span>
                      {fixStatusLabel(alert.fixStatus)}
                      {alert.fixStatusDetail && alert.fixStatusDetail.toLowerCase() !== fixStatusLabel(alert.fixStatus)?.toLowerCase() && (
                        <span className="text-muted-foreground text-xs ml-2">({alert.fixStatusDetail})</span>
                      )}
                    </span>
                  </div>
                )}
              </div>
            </section>

            {/* Asset */}
            <section className="space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Asset</h3>
              <div className="space-y-2 text-sm">
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Asset</span>
                  <Link href={`/assets/${alert.assetId}`} className="hover:underline text-primary">
                    {assetLabel}
                  </Link>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Tags</span>
                  <TagList tags={alertTags?.assetTags} />
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-28 text-muted-foreground shrink-0">Detected</span>
                  <span suppressHydrationWarning>{new Date(alert.detectedAt).toLocaleDateString()}</span>
                </div>
                {alert.resolvedAt && (
                  <div className="flex items-center gap-2">
                    <span className="w-28 text-muted-foreground shrink-0">Resolved</span>
                    <span suppressHydrationWarning>{new Date(alert.resolvedAt).toLocaleDateString()}</span>
                  </div>
                )}
                {alert.resolveReason && (
                  <div className="flex items-start gap-2">
                    <span className="w-28 text-muted-foreground shrink-0">Resolve Reason</span>
                    <span className="text-sm">{alert.resolveReason}</span>
                  </div>
                )}
                {slaEnabled && (
                  <div className="flex items-center gap-2">
                    <span className="w-28 text-muted-foreground shrink-0">Due Date</span>
                    <div className="flex items-center gap-2">
                      {alert.dueDate ? (
                        <>
                          <span suppressHydrationWarning>{new Date(alert.dueDate).toLocaleDateString()}</span>
                          <Badge variant="outline" className={`text-xs ${
                            getSlaStatus(new Date(alert.dueDate)) === 'overdue' ? 'bg-red-50 text-red-700 border-red-200' :
                            getSlaStatus(new Date(alert.dueDate)) === 'urgent' ? 'bg-orange-50 text-orange-700 border-orange-200' :
                            getSlaStatus(new Date(alert.dueDate)) === 'warning' ? 'bg-yellow-50 text-yellow-700 border-yellow-200' :
                            'bg-green-50 text-green-700 border-green-200'
                          }`}>
                            {formatDaysUntilDue(new Date(alert.dueDate))}
                          </Badge>
                        </>
                      ) : (
                        <Badge variant="outline" className="text-xs bg-blue-50 text-blue-700 border-blue-200">
                          {bod?.bodTimeline === "next_upgrade" ? "Next upgrade" : "Unscored (no CVSS score yet)"}
                        </Badge>
                      )}
                    </div>
                  </div>
                )}
                {slaEnabled && bod && (
                  <BodTimelineDetail
                    alert={bod}
                    exposed={alertTags ? alertTags.assetTags.some((t) => t.name === INTERNET_FACING_TAG) : null}
                  />
                )}
              </div>
            </section>

            {/* Management */}
            <section className="space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Management</h3>
              <div className="space-y-4">
                <div className="flex items-center gap-2">
                  <span className="w-28 text-sm text-muted-foreground shrink-0">Status</span>
                  <Select value={status} onValueChange={onStatusChange} disabled={savingStatus}>
                    <SelectTrigger className="h-8 w-36 text-sm" style={statusSelectStyle(status)}>
                      <span className="flex items-center gap-1.5">
                        <StatusIcon status={status} />
                        <span className={statusColorClass(status)}>
                          <SelectValue>{STATUS_LABELS[status] ?? status}</SelectValue>
                        </span>
                      </span>
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="open"><StatusOptionLabel status="open" label="Open" /></SelectItem>
                      <SelectItem value="in_progress"><StatusOptionLabel status="in_progress" label="In Progress" /></SelectItem>
                      <SelectItem value="resolved"><StatusOptionLabel status="resolved" label="Resolved" /></SelectItem>
                      <SelectItem value="ignored"><StatusOptionLabel status="ignored" label="Ignored" /></SelectItem>
                    </SelectContent>
                  </Select>
                  {grouped && <span className="text-xs text-muted-foreground">Applies to {grouped.members.length} packages</span>}
                </div>
                {missingSince && (status === "open" || status === "in_progress") && (
                  <p className="flex items-start gap-1.5 rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-800 dark:bg-amber-950/30 dark:text-amber-200">
                    <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span suppressHydrationWarning>
                      heretix-api has not reported this vulnerability since {missingSince.toLocaleString()}, although
                      the package has not changed. If it stays unreported, it is resolved automatically after{" "}
                      {graceEndsAt(missingSince).toLocaleString()}, once heretix-api has loaded its sources again since then.
                    </span>
                  </p>
                )}
                {vexSuggestions.length > 0 && (
                  <div className="rounded-md border bg-muted/40 p-3 space-y-3">
                    <p className="flex items-center gap-1.5 text-xs font-medium">
                      <Info className="h-3.5 w-3.5 shrink-0" />
                      Same finding already judged elsewhere
                    </p>
                    {vexSuggestions.map((s, i) => (
                      <div key={i} className="space-y-1.5 text-xs">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-medium">{s.assetName}</span>
                          {s.assetTags.map((t) => (
                            <Badge key={t} variant="outline" className="text-[10px] px-1 py-0">{t}</Badge>
                          ))}
                        </div>
                        <p>
                          {isIgnoreReason(s.reason) ? IGNORE_REASONS[s.reason] : s.reason}
                          {s.justification
                            ? `: ${VEX_JUSTIFICATION_LABELS[s.justification] ?? s.justification}`
                            : ""}
                        </p>
                        <p className="text-muted-foreground" suppressHydrationWarning>
                          {s.decidedBy ? `${s.decidedBy}, ` : ""}
                          {new Date(s.decidedAt).toLocaleDateString()}
                        </p>
                        {s.requiresReverification && (
                          <p className="text-amber-700 dark:text-amber-500">
                            {s.environmentDiffers
                              ? "This asset has different tags, and this justification depends on the deployment. Verify it still holds here."
                              : "This justification depends on the deployment, not the package itself. Verify it still holds here."}
                          </p>
                        )}
                        <Button
                          size="sm"
                          variant="outline"
                          className="h-7 text-xs"
                          onClick={() => onApplyVexSuggestion(s.reason, s.justification)}
                          disabled={savingStatus}
                        >
                          Apply this judgment
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
                {status === "ignored" && alert.notApplicableByScan && (
                  <p className="rounded-md border border-dashed p-3 text-xs text-muted-foreground">
                    The scan set this aside because the server does not run the role this CVE is in (none of the features the role needs is installed). It reopens by itself if the role is installed. Changing the reason by hand makes it your decision, which the scan leaves alone.
                  </p>
                )}
                {status === "ignored" && (
                  <div className="space-y-2 rounded-md border p-3">
                    <div className="flex items-center gap-2">
                      <span className="w-28 text-sm text-muted-foreground shrink-0">Reason</span>
                      <Select value={ignoreReason} onValueChange={onChangeIgnoreReason}>
                        <SelectTrigger className="h-8 text-sm w-1/2">
                          <SelectValue>
                            {isIgnoreReason(ignoreReason)
                              ? IGNORE_REASONS[ignoreReason]
                              : <span className="text-muted-foreground">Select reason...</span>}
                          </SelectValue>
                        </SelectTrigger>
                        <SelectContent>
                          {Object.entries(IGNORE_REASONS).map(([value, label]) => (
                            <SelectItem key={value} value={value}>{label}</SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    {isIgnoreReason(ignoreReason) && (
                      <p className="pl-30 text-xs text-muted-foreground">{IGNORE_REASON_HINTS[ignoreReason]}</p>
                    )}
                    {ignoreReason === "not_affected" && (
                      <div className="flex items-center gap-2">
                        <span className="w-28 text-sm text-muted-foreground shrink-0">VEX Justification</span>
                        <Select value={vexJustification} onValueChange={(v) => setVexJustification(v ?? "")}>
                          <SelectTrigger className="h-8 text-sm w-1/2">
                            <SelectValue>{vexJustification ? VEX_JUSTIFICATION_LABELS[vexJustification] : <span className="text-muted-foreground">Select justification...</span>}</SelectValue>
                          </SelectTrigger>
                          <SelectContent>
                            {Object.entries(VEX_JUSTIFICATION_LABELS).map(([value, label]) => (
                              <SelectItem key={value} value={value}>{label}</SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>
                    )}
                    <div className="flex gap-2">
                      <span className="w-28 pt-1.5 text-sm text-muted-foreground shrink-0">Comment</span>
                      <Textarea
                        value={ignoreComment}
                        onChange={(e) => setIgnoreComment(e.target.value)}
                        placeholder="Optional: why, recorded on the timeline with the change"
                        className="min-h-16 resize-none text-sm"
                      />
                    </div>
                    <div className="flex items-center gap-3">
                      <Button size="sm" onClick={onSaveIgnore} disabled={!ignoreComplete || savingStatus || commentUnrecorded}>
                        {savingStatus ? "Saving..." : "Save"}
                      </Button>
                      {commentUnrecorded ? (
                        <span className="text-xs text-amber-700 dark:text-amber-500">
                          A comment is recorded when the status or the reason changes; use Notes for anything else.
                        </span>
                      ) : pendingIgnore && (
                        <span className="text-xs text-amber-700 dark:text-amber-500">
                          {ignoreComplete
                            ? "Not saved yet."
                            : "Select a reason to record why this alert is being ignored."}
                        </span>
                      )}
                    </div>
                  </div>
                )}
                <div className="space-y-1.5">
                  <span className="text-sm text-muted-foreground">Notes</span>
                  <Textarea
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder="Add notes..."
                    className="text-sm min-h-24 resize-none"
                  />
                  <div className="flex items-center justify-end gap-3">
                    {grouped && ownNotes > 0 && (
                      <span className="text-xs text-muted-foreground">
                        {ownNotes} of the {grouped.members.length} packages {ownNotes === 1 ? "has" : "have"} other notes, which are kept.
                      </span>
                    )}
                    <Button size="sm" onClick={onSaveNotes} disabled={savingNotes}>
                      {savingNotes ? "Saving..." : "Save"}
                    </Button>
                  </div>
                </div>
              </div>
            </section>
          </TabsContent>

          <TabsContent value="nvd" className="flex-1 overflow-y-auto px-6 py-4">
            <NvdTab detail={vulnDetail} loading={loadingDetail} error={fetchError} />
          </TabsContent>

          <TabsContent value="osv" className="flex-1 overflow-y-auto px-6 py-4">
            <OsvTab
              detail={vulnDetail}
              loading={loadingDetail}
              error={fetchError}
              alert={alert ? { ecosystem: alert.ecosystem, packageName: alert.packageName, sourcePackage: alert.sourcePackage ?? group?.sourcePackage, version: alert.packageVersion } : null}
            />
          </TabsContent>

          <TabsContent value="advisory" className="flex-1 overflow-y-auto px-6 py-4">
            <AdvisoryTab
              detail={vulnDetail}
              loading={loadingDetail}
              alert={alert ? { ecosystem: alert.ecosystem, packageName: alert.packageName, sourcePackage: alert.sourcePackage ?? group?.sourcePackage } : null}
            />
          </TabsContent>

          <TabsContent value="cna" className="flex-1 overflow-y-auto px-6 py-4">
            <CnaTab detail={vulnDetail} loading={loadingDetail} />
          </TabsContent>

          <TabsContent value="dependents" className="flex-1 overflow-y-auto px-6 py-4">
            <AlertDependentsTab alertId={alert.id} open={open} onNavigate={() => onOpenChange(false)} />
          </TabsContent>

          <TabsContent value="timeline" className="flex-1 overflow-y-auto px-6 py-4">
            <AlertTimelineTab alertId={alert.id} open={open} refreshKey={timelineKey} />
          </TabsContent>

          {aiEnabled && (
            <TabsContent value="ai" className="flex-1 flex flex-col min-h-0 px-6 py-4">
              <AlertAiChatTab alertId={alert.id} open={open} aiEnabled={aiEnabled} />
            </TabsContent>
          )}
        </Tabs>

      </SheetContent>
    </Sheet>
  )
}

/**
 * Whose advisory an AlmaLinux or Rocky Linux alert's fix rests on (lib/fix-source.ts): the
 * distro's own, linked to its errata page, or Red Hat's only, which dnf may not list yet.
 */
function FixSourceRow({ alert }: { alert: { ecosystem: string; fixedVersion?: string | null; distroAdvisory?: string | null } }) {
  const source = fixSourceOf(alert)
  const distro = distroName(alert.ecosystem)
  if (!source || !distro) return null
  const url = alert.distroAdvisory ? distroAdvisoryUrl(alert.ecosystem, alert.distroAdvisory) : null
  return (
    <div className="flex items-start gap-2">
      <span className="w-28 text-muted-foreground shrink-0">Fix source</span>
      <div className="space-y-1">
        <div className="flex items-center gap-2">
          <FixSourceBadge source={source} ecosystem={alert.ecosystem} />
          {alert.distroAdvisory && (url
            ? <a href={url} target="_blank" rel="noopener noreferrer" className="font-mono text-xs hover:underline">{alert.distroAdvisory}</a>
            : <span className="font-mono text-xs">{alert.distroAdvisory}</span>)}
        </div>
        <p className="text-xs text-muted-foreground">{fixSourceHint(source, distro)}</p>
      </div>
    </div>
  )
}

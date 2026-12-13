"use client"

import { useState } from "react"
import Link from "next/link"
import { FaTriangleExclamation, FaVirus } from "react-icons/fa6"
import { SeverityBadge, StatusBadge } from "@/components/ui/severity-badge"
import { AlertDetailSheet, type SheetAlert } from "@/components/alerts/alert-detail-sheet"

/**
 * The alert list of the dashboard's cards (KEV Alerts, Recent Alerts), one row layout for both:
 * three columns: when it was found, how severe, which CVE (marked when known exploited), one per
 * line, then the package (and version) with its asset and EPSS under it, written in
 * full (a long name wraps rather than being cut), then the status. A known exploited
 * vulnerability is marked in either list.
 *
 * `alerts` are the newest ones to show; `total` counts all of them, for the link to the rest.
 */
export function AlertList({
  alerts: initialAlerts,
  total,
  emptyText,
  viewAllHref,
  viewAllLabel,
}: {
  alerts: SheetAlert[]
  total: number
  emptyText: string
  viewAllHref: string
  viewAllLabel: string
}) {
  const [alerts, setAlerts] = useState<SheetAlert[]>(initialAlerts)
  const [selected, setSelected] = useState<SheetAlert | null>(null)
  const [open, setOpen] = useState(false)

  function handleClick(alert: SheetAlert) {
    setSelected(alert)
    setOpen(true)
  }

  function handleStatusChange(alertId: string, status: string) {
    setAlerts((prev) => prev.map((a) => (a.id === alertId ? { ...a, status } : a)))
    setSelected((prev) => (prev?.id === alertId ? { ...prev, status } : prev))
  }

  if (alerts.length === 0) {
    return <p className="text-sm text-muted-foreground">{emptyText}</p>
  }

  return (
    <>
      <div className="space-y-2">
        {alerts.map((alert) => (
          <div
            key={alert.id}
            onClick={() => handleClick(alert)}
            className="flex items-center gap-3 rounded-md border p-3 text-sm cursor-pointer hover:bg-muted/50 transition-colors"
          >
            {/* Column 1: one item per line. */}
            <div className="shrink-0 space-y-1 text-xs">
              <div suppressHydrationWarning className="text-muted-foreground whitespace-nowrap">{new Date(alert.detectedAt).toLocaleString()}</div>
              <div><SeverityBadge score={alert.cvssScore} severity={alert.severity} /></div>
              <div className="flex items-center gap-1.5 font-medium">
                {alert.isKev && <FaTriangleExclamation className="h-3.5 w-3.5 text-red-600 shrink-0" title="Known exploited (CISA KEV)" />}
                {alert.externalId.startsWith("MAL-") && <FaVirus className="h-3 w-3 text-red-600 shrink-0" title="Malicious Package" />}
                <span className="font-mono">{alert.externalId}</span>
              </div>
            </div>
            {/* Column 2: the package and where it is. */}
            <div className="flex-1 space-y-0.5 min-w-0">
              <div className="font-medium break-words">{alert.packageName} {alert.packageVersion}</div>
              <div className="flex flex-wrap items-baseline gap-x-3 text-xs text-muted-foreground">
                <Link
                  href={`/assets/${alert.assetId}`}
                  className="hover:underline break-words"
                  onClick={(e) => e.stopPropagation()}
                >
                  {alert.asset.name || alert.asset.hostname}
                </Link>
                {alert.epssScore != null && <span className="whitespace-nowrap">EPSS: {alert.epssScore.toFixed(3)}</span>}
              </div>
            </div>
            {/* Column 3 */}
            <div className="shrink-0"><StatusBadge status={alert.status} /></div>
          </div>
        ))}
        <div className="pt-1">
          <Link href={viewAllHref} className="text-xs text-muted-foreground hover:underline">
            {viewAllLabel} ({total.toLocaleString()}) →
          </Link>
        </div>
      </div>
      <AlertDetailSheet
        key={selected?.id}
        alert={selected}
        open={open}
        onOpenChange={setOpen}
        onStatusChange={handleStatusChange}
      />
    </>
  )
}

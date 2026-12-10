"use client"

import * as React from "react"
import Link from "next/link"
import { Bell } from "lucide-react"
import { Button } from "@/components/ui/button"
import { AlertSummaryBadges, type AlertSummary } from "@/components/alerts/alert-summary-badges"
import { CountUnitToggle } from "@/components/count-unit/count-unit-toggle"
import { countUnitNote, type CountUnit } from "@/lib/count-unit"

/**
 * How the asset page counts its alerts: by source package (every finding, the unit the Alerts
 * list shows a row for) or by binary package (every alert). The page holds both counts, so the
 * switch changes them at once; the choice is the user's standing one (lib/count-unit.ts), which
 * every summary screen reads, and starts from what the server read.
 */
export type AlertView = CountUnit

const AlertViewContext = React.createContext<{ view: AlertView; setView: (v: AlertView) => void }>({ view: "binary", setView: () => {} })

export function AlertViewProvider({ initial, children }: { initial: CountUnit; children: React.ReactNode }) {
  const [view, setView] = React.useState<AlertView>(initial)
  return <AlertViewContext.Provider value={{ view, setView }}>{children}</AlertViewContext.Provider>
}

export function useAlertView() {
  return React.useContext(AlertViewContext)
}

/**
 * The shared Source / Binary switch with its label, for the page's breadcrumb row: it governs the
 * whole page (the summary and the Packages tab), so it sits above both. It changes this page's
 * counts without asking the server again.
 */
export function AlertViewToggle() {
  const { view, setView } = useAlertView()
  return (
    <div className="flex items-center gap-2">
      <span className="text-xs text-muted-foreground" title={countUnitNote(view)}>Count alerts by</span>
      <CountUnitToggle unit={view} onChange={setView} />
    </div>
  )
}

type Counts = { summary: AlertSummary; kevCount: number }

/** The Open Alert Summary, with the toggle beside its title, counting as the view says. */
export function AlertSummaryBlock({ binary, source, assetId }: { binary: Counts; source: Counts; assetId: string }) {
  const { view } = useAlertView()
  const counts = view === "source" ? source : binary
  return (
    <div className="rounded-lg border p-4 space-y-2 w-fit min-w-64">
      <h2 className="text-sm font-semibold">Open Alert Summary</h2>
      <AlertSummaryBadges summary={counts.summary} kevCount={counts.kevCount} assetId={assetId} />
      <p className="text-xs text-muted-foreground">{countUnitNote(view)}</p>
    </div>
  )
}

/**
 * The page's Open Alerts button, counting as the switch says: findings by source (the rows the
 * Alerts list it opens shows), or every alert by binary package. "+" when the count is a floor
 * (heretix-api cut some packages' findings short).
 */
export function OpenAlertsButton({ assetId, binary, source, more }: { assetId: string; binary: number; source: number; more: boolean }) {
  const { view } = useAlertView()
  const count = view === "source" ? source : binary
  return (
    <Link href={`/alerts?assetId=${assetId}`}>
      <Button variant="destructive" size="sm">
        <Bell className="h-4 w-4" />
        {count.toLocaleString()}{more ? "+" : ""} Open Alerts
      </Button>
    </Link>
  )
}

"use client"

import * as React from "react"
import { useSearchParams } from "next/navigation"
import { AlertSummaryBadges, type AlertSummary } from "@/components/alerts/alert-summary-badges"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"

/**
 * How the asset page counts its alerts: by binary package (every alert), or by source package
 * (every finding, the unit the Alerts list shows a row for). Kept in the address (`?view=source`)
 * like the selected tab, so Back from an alert returns to the same view; the default, binary, is
 * left out of it.
 */
export type AlertView = "binary" | "source"

const AlertViewContext = React.createContext<{ view: AlertView; setView: (v: AlertView) => void }>({ view: "binary", setView: () => {} })

export function AlertViewProvider({ children }: { children: React.ReactNode }) {
  // Read from the address in the browser, not from what the server rendered: Back restores
  // an earlier render that knows nothing of the `?view=` written since (see UrlTabs).
  const fromAddress = useSearchParams().get("view")
  const [view, setViewState] = React.useState<AlertView>(fromAddress === "source" ? "source" : "binary")

  function setView(next: AlertView) {
    setViewState(next)
    const url = new URL(window.location.href)
    if (next === "binary") url.searchParams.delete("view")
    else url.searchParams.set("view", next)
    window.history.replaceState(window.history.state, "", url)
  }

  return <AlertViewContext.Provider value={{ view, setView }}>{children}</AlertViewContext.Provider>
}

export function useAlertView() {
  return React.useContext(AlertViewContext)
}

const OPTIONS: { value: AlertView; label: string; title: string }[] = [
  { value: "binary", label: "Binary", title: "Count every alert, per binary package" },
  { value: "source", label: "Source", title: "Count findings: one per source package, version and vulnerability, as the Alerts list shows them" },
]

/** The same tabs as the page's, in a small size: only the choice, no panels. */
export function AlertViewToggle() {
  const { view, setView } = useAlertView()
  return (
    <Tabs value={view} onValueChange={(v) => setView(v === "source" ? "source" : "binary")}>
      <TabsList aria-label="Count alerts by" className="h-7 p-0.5">
        {OPTIONS.map((o) => (
          <TabsTrigger key={o.value} value={o.value} title={o.title} className="px-2 py-0.5 text-xs">
            {o.label}
          </TabsTrigger>
        ))}
      </TabsList>
    </Tabs>
  )
}

type Counts = { summary: AlertSummary; kevCount: number }

/** The Open Alert Summary, with the toggle beside its title, counting as the view says. */
export function AlertSummaryBlock({ binary, source, assetId }: { binary: Counts; source: Counts; assetId: string }) {
  const { view } = useAlertView()
  const counts = view === "source" ? source : binary
  return (
    <div className="rounded-lg border p-4 space-y-2 w-fit min-w-64">
      <div className="flex items-center justify-between gap-4">
        <h2 className="text-sm font-semibold">Open Alert Summary</h2>
        <AlertViewToggle />
      </div>
      <AlertSummaryBadges summary={counts.summary} kevCount={counts.kevCount} assetId={assetId} />
      {view === "source" && (
        <p className="text-xs text-muted-foreground">
          Counted per source package, version and vulnerability, as the Alerts list shows them.
        </p>
      )}
    </div>
  )
}

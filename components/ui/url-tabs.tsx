"use client"

import * as React from "react"
import { useSearchParams } from "next/navigation"
import { Tabs } from "@/components/ui/tabs"

/**
 * Tabs that keep the selected tab in the address (`?tab=packages`), so that coming back to the
 * page with the browser's Back button (from an alert opened out of one of its tabs, say) opens
 * the tab that was open, not the first one.
 *
 * The tab is written with history.replaceState: the entry the user leaves from is the one that
 * names the tab, and switching tabs adds no history of its own, so Back from the alert is one
 * step. Not router.replace, which would run the page's server side again (the asset page reads
 * its whole package list) for a click that changes nothing it renders.
 *
 * The first tab is the default and is left out of the address, as is every other parameter in
 * `drop` when the tab changes (a link's `focus` is meant for the tab it opened, not the next).
 *
 * The tab to open is read from the address here, in the browser, and not taken from what the
 * server rendered (`defaultValue`, which is only the fallback). Back restores the page's earlier
 * render without asking the server again, and that render knows nothing of the `?tab=` written
 * since: opening on its tab would show the first one under an address that names another.
 * useSearchParams follows the restored address, so it is the one to trust.
 */
export function UrlTabs({
  defaultValue,
  values,
  firstValue,
  param = "tab",
  drop = [],
  ...props
}: Omit<React.ComponentProps<typeof Tabs>, "value" | "onValueChange"> & {
  /** The tab the page chose: used when the address names none that exists. */
  defaultValue: string
  /** The tabs there are (a tab the page leaves out cannot be opened by an address). */
  values: readonly string[]
  /** The tab that needs no `?tab=`. */
  firstValue: string
  param?: string
  drop?: string[]
}) {
  const fromAddress = useSearchParams().get(param)
  const [value, setValue] = React.useState(fromAddress !== null && values.includes(fromAddress) ? fromAddress : defaultValue)

  function change(next: unknown) {
    if (typeof next !== "string") return
    setValue(next)
    // The address as it is now, whatever else has been added to it.
    const url = new URL(window.location.href)
    if (next === firstValue) url.searchParams.delete(param)
    else url.searchParams.set(param, next)
    for (const p of drop) url.searchParams.delete(p)
    window.history.replaceState(window.history.state, "", url)
  }

  return <Tabs {...props} value={value} onValueChange={change} />
}

"use client"

import * as React from "react"
import { useRouter } from "next/navigation"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { COUNT_UNIT_COOKIE, type CountUnit } from "@/lib/count-unit"

const OPTIONS: { value: CountUnit; label: string; title: string }[] = [
  { value: "binary", label: "Binary", title: "Count every alert, per binary package" },
  { value: "source", label: "Source", title: "Count findings: one per source package, version and vulnerability, as the Alerts list shows them" },
]

/** A year: the choice is a standing preference, not a session's. */
const MAX_AGE = 365 * 24 * 60 * 60

export function writeCountUnit(unit: CountUnit) {
  document.cookie = `${COUNT_UNIT_COOKIE}=${unit}; path=/; max-age=${MAX_AGE}; samesite=lax`
}

/**
 * Source / Binary, the unit every summary screen counts alerts in (lib/count-unit.ts). The
 * choice is kept in a cookie for every screen. By default the server counts again
 * (router.refresh); a screen that holds both counts already passes onChange instead.
 */
export function CountUnitToggle({ unit, onChange }: { unit: CountUnit; onChange?: (unit: CountUnit) => void }) {
  const router = useRouter()
  const [pending, startTransition] = React.useTransition()
  function choose(value: string) {
    const next: CountUnit = value === "source" ? "source" : "binary"
    if (next === unit) return
    writeCountUnit(next)
    if (onChange) onChange(next)
    else startTransition(() => router.refresh())
  }
  return (
    <Tabs value={unit} onValueChange={choose}>
      {/* Outlined: other tabs on the page are plain, this one is a setting that changes every count. */}
      <TabsList aria-label="Count alerts by" aria-busy={pending} className="h-7 border border-input p-0.5">
        {OPTIONS.map((o) => (
          <TabsTrigger key={o.value} value={o.value} title={o.title} className="px-2 py-0.5 text-xs text-foreground">
            {o.label}
          </TabsTrigger>
        ))}
      </TabsList>
    </Tabs>
  )
}

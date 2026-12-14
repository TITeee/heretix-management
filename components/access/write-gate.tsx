"use client"

import { createContext, useContext } from "react"

/**
 * How a page shows the controls that change something:
 *  - "edit": as they are.
 *  - "locked": shown but disabled, with the reason (an operator on another team's asset), so the
 *    user sees the feature exists and why it is not theirs here.
 *  - "hidden": not shown (a viewer, who changes nothing; the banner says why).
 * The routes refuse the change whatever is shown.
 */
export type WriteMode = "edit" | "locked" | "hidden"

const WriteModeContext = createContext<{ mode: WriteMode; reason?: string } | null>(null)

/** Sets the mode for the controls of one asset's page (or of one alert's panel). */
export function WriteModeProvider({ mode, reason, children }: { mode: WriteMode; reason?: string; children: React.ReactNode }) {
  return <WriteModeContext.Provider value={{ mode, reason }}>{children}</WriteModeContext.Provider>
}

/** The mode set above, or null when no page set one. */
export function useWriteMode() {
  return useContext(WriteModeContext)
}

/**
 * Wraps controls that change something. Locked disables every button inside at once (a disabled
 * fieldset), without changing the controls' own code.
 */
export function WriteGate({ mode: given, children }: { mode?: WriteMode; children: React.ReactNode }) {
  const ctx = useContext(WriteModeContext)
  const mode = given ?? ctx?.mode ?? "edit"
  if (mode === "hidden") return null
  if (mode === "locked") {
    return (
      <fieldset disabled title={ctx?.reason} className="contents">
        {children}
      </fieldset>
    )
  }
  return <>{children}</>
}

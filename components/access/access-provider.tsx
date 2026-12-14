"use client"

import { createContext, useContext, useMemo } from "react"
import { canEditAsset, canWrite } from "@/lib/permissions"

/**
 * The signed-in user's role and teams, for the pages to show only what the user may do. The
 * routes refuse the rest whatever the page shows (lib/write-auth.ts, lib/team-access.ts).
 */
type AccessValue = { role: string; teamIds: string[] }

const AccessContext = createContext<AccessValue>({ role: "", teamIds: [] })

export function AccessProvider({ role, teamIds, children }: AccessValue & { children: React.ReactNode }) {
  const value = useMemo(() => ({ role, teamIds }), [role, teamIds])
  return <AccessContext.Provider value={value}>{children}</AccessContext.Provider>
}

export function useAccess() {
  const { role, teamIds } = useContext(AccessContext)
  return useMemo(() => ({
    role,
    teamIds,
    isAdmin: role === "admin",
    /** Changes anything at all (not a viewer). */
    canWrite: canWrite(role),
    /** Changes an asset of this team (null or undefined: no team). */
    canEditAsset: (teamId: string | null | undefined) => canEditAsset(role, teamIds, teamId),
    /** In at least one team: the Alerts list opens on "My teams". */
    hasTeams: teamIds.length > 0,
  }), [role, teamIds])
}

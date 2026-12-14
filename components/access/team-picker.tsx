"use client"

import { useEffect, useState } from "react"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { useAccess } from "@/components/access/access-provider"

const NONE = "none"

/**
 * The team a new asset is created in. An operator picks one of their own teams (the one, when
 * they are in only one), an admin any team; both may pick none. Shown only when there is a team
 * to pick. The route checks the choice again (lib/team-access.ts newAssetTeam).
 * `onChange` gets the team id, or null for none.
 */
export function TeamPicker({ value, onChange }: { value: string | null; onChange: (teamId: string | null) => void }) {
  const { isAdmin, teamIds } = useAccess()
  const [options, setOptions] = useState<{ id: string; name: string }[]>([])

  useEffect(() => {
    let live = true
    fetch("/api/teams")
      .then((r) => (r.ok ? r.json() : []))
      .then((teams: { id: string; name: string }[]) => {
        if (!live) return
        const mine = isAdmin ? teams : teams.filter((t) => teamIds.includes(t.id))
        setOptions(mine)
        // Someone in one team creates in it unless they choose otherwise.
        if (!isAdmin && mine.length === 1) onChange(mine[0].id)
      })
      .catch(() => {})
    return () => { live = false }
    // onChange is the page's setter; asking once per user is enough.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAdmin, teamIds])

  if (options.length === 0) return null
  const label = value ? options.find((t) => t.id === value)?.name : "No team"
  return (
    <div className="space-y-2">
      <label className="text-sm font-medium">Team</label>
      <Select value={value ?? NONE} onValueChange={(v) => { if (v) onChange(v === NONE ? null : v) }}>
        <SelectTrigger className="w-60">
          <SelectValue>{label}</SelectValue>
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={NONE}>No team</SelectItem>
          {options.map((t) => <SelectItem key={t.id} value={t.id}>{t.name}</SelectItem>)}
        </SelectContent>
      </Select>
      <p className="text-xs text-muted-foreground">The team a new asset belongs to. An asset that already exists keeps its team.</p>
    </div>
  )
}

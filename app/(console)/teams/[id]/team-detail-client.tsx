"use client"

import { useCallback, useEffect, useMemo, useState } from "react"
import Link from "next/link"
import { Trash2 } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { AddItemsPopover, type AddItemOption, type AddItemsSource } from "@/components/items/add-items-popover"
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb"

type Member = { id: string; email: string; name: string | null }
type AssetRow = { id: string; name: string; hostname: string; assetType: string; teamId: string | null }

/**
 * Every asset, offered for the team. One that is in another team says so: adding it moves it.
 * Module level, as AddItemsPopover asks of a source.
 */
const assetSource = (teamId: string): AddItemsSource => ({
  kind: "local",
  load: async () => {
    const [assetsRes, teamsRes] = await Promise.all([fetch("/api/assets"), fetch("/api/teams")])
    if (!assetsRes.ok) throw new Error(`assets: ${assetsRes.status}`)
    const assets: AssetRow[] = await assetsRes.json()
    const teams: { id: string; name: string }[] = teamsRes.ok ? await teamsRes.json() : []
    const teamName = new Map(teams.map((t) => [t.id, t.name]))
    return assets
      .filter((a) => a.teamId !== teamId)
      .map((a): AddItemOption => {
        const host = a.hostname && a.hostname !== a.name ? a.hostname : undefined
        const from = a.teamId ? `moves from ${teamName.get(a.teamId) ?? "another team"}` : undefined
        return { value: a.id, label: a.name || a.hostname, detail: [host, from].filter(Boolean).join(" · ") || undefined }
      })
  },
})

export function TeamDetailClient({ team }: { team: { id: string; name: string; description: string | null; members: Member[] } }) {
  const [assets, setAssets] = useState<AssetRow[] | null>(null)
  const [removing, setRemoving] = useState<string | null>(null)
  const [error, setError] = useState("")
  const source = useMemo(() => assetSource(team.id), [team.id])

  const load = useCallback(async () => {
    const res = await fetch("/api/assets")
    if (!res.ok) { setError("Failed to load the assets."); return }
    const all: AssetRow[] = await res.json()
    setAssets(all.filter((a) => a.teamId === team.id).sort((a, b) => (a.name || a.hostname).localeCompare(b.name || b.hostname)))
  }, [team.id])

  useEffect(() => { load() }, [load])

  async function change(action: "add" | "remove", assetIds: string[]) {
    setError("")
    const res = await fetch(`/api/teams/${team.id}/assets`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action, assetIds }),
    })
    if (!res.ok) setError((await res.json().catch(() => ({}))).error ?? "Failed to change the team's assets.")
    await load()
  }

  async function remove(assetId: string) {
    setRemoving(assetId)
    try { await change("remove", [assetId]) } finally { setRemoving(null) }
  }

  return (
    <div className="space-y-6">
      <Breadcrumb>
        <BreadcrumbList>
          <BreadcrumbItem><BreadcrumbLink href="/teams">Teams</BreadcrumbLink></BreadcrumbItem>
          <BreadcrumbSeparator />
          <BreadcrumbItem><BreadcrumbPage>{team.name}</BreadcrumbPage></BreadcrumbItem>
        </BreadcrumbList>
      </Breadcrumb>

      <div>
        <h1 className="text-2xl font-bold">{team.name}</h1>
        {team.description && <p className="mt-1 text-sm text-muted-foreground">{team.description}</p>}
      </div>

      <div className="space-y-2">
        <h2 className="text-lg font-semibold">Members ({team.members.length})</h2>
        {team.members.length === 0 ? (
          <p className="text-sm text-amber-700 dark:text-amber-400">
            No members: only admins can change this team&apos;s assets. Add members from the Teams page.
          </p>
        ) : (
          <div className="flex flex-wrap gap-1">
            {team.members.map((m) => (
              <Badge key={m.id} variant="secondary" className="font-normal">{m.name ? `${m.name} (${m.email})` : m.email}</Badge>
            ))}
          </div>
        )}
      </div>

      <div className="space-y-3">
        <h2 className="text-lg font-semibold">Assets ({assets?.length ?? "…"})</h2>
        <AddItemsPopover
          title="Add assets"
          noun="assets"
          source={source}
          excluded={new Set(assets?.map((a) => a.id) ?? [])}
          onAdd={(assetIds) => change("add", assetIds)}
        />
        {error && <p className="text-sm text-destructive">{error}</p>}
        <div className="rounded-lg border">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b bg-muted/50">
                <th className="px-4 py-3 text-left font-medium">Name</th>
                <th className="px-4 py-3 text-left font-medium">Hostname</th>
                <th className="px-4 py-3 text-left font-medium">Type</th>
                <th className="px-4 py-3" />
              </tr>
            </thead>
            <tbody>
              {assets === null && (
                <tr><td colSpan={4} className="px-4 py-8 text-center text-muted-foreground">Loading...</td></tr>
              )}
              {assets?.length === 0 && (
                <tr><td colSpan={4} className="px-4 py-8 text-center text-muted-foreground">No assets in this team</td></tr>
              )}
              {assets?.map((a) => (
                <tr key={a.id} className="border-b last:border-0 hover:bg-muted/30">
                  <td className="px-4 py-3 font-medium">
                    <Link href={`/assets/${a.id}`} className="hover:underline">{a.name || a.hostname}</Link>
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">{a.hostname}</td>
                  <td className="px-4 py-3"><Badge variant="outline" className="capitalize text-xs">{a.assetType}</Badge></td>
                  <td className="px-4 py-3 text-right">
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      title="Take out of the team (the asset stays, with no team)"
                      disabled={removing === a.id}
                      onClick={() => remove(a.id)}
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}

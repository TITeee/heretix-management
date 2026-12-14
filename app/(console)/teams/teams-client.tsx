"use client"

import { useRouter } from "next/navigation"
import { useEffect, useState } from "react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
  DialogDescription,
} from "@/components/ui/dialog"
import { Plus, Pencil, Trash2 } from "lucide-react"
import { TEAM_DESCRIPTION_MAX, TEAM_NAME_MAX } from "@/lib/teams"

type Team = {
  id: string
  name: string
  description: string | null
  memberCount: number
  assetCount: number
  memberIds: string[]
}

type UserRow = { id: string; email: string; name: string | null; role: string }

export function TeamsClient() {
  const router = useRouter()
  const [teams, setTeams] = useState<Team[]>([])
  const [users, setUsers] = useState<UserRow[]>([])
  const [loading, setLoading] = useState(true)

  const [dialogOpen, setDialogOpen] = useState(false)
  const [editing, setEditing] = useState<Team | null>(null)
  const [form, setForm] = useState({ name: "", description: "", memberIds: new Set<string>() })
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState("")
  const [deleteTarget, setDeleteTarget] = useState<Team | null>(null)
  const [deleting, setDeleting] = useState(false)
  const [deleteError, setDeleteError] = useState("")

  async function load() {
    const [t, u] = await Promise.all([fetch("/api/teams"), fetch("/api/users")])
    if (t.ok) setTeams(await t.json())
    if (u.ok) setUsers(await u.json())
    setLoading(false)
  }

  useEffect(() => { load() }, [])

  function openCreate() {
    setEditing(null)
    setForm({ name: "", description: "", memberIds: new Set() })
    setError("")
    setDialogOpen(true)
  }

  function openEdit(team: Team) {
    setEditing(team)
    setForm({ name: team.name, description: team.description ?? "", memberIds: new Set(team.memberIds) })
    setError("")
    setDialogOpen(true)
  }

  function toggleMember(id: string) {
    const next = new Set(form.memberIds)
    if (next.has(id)) next.delete(id)
    else next.add(id)
    setForm({ ...form, memberIds: next })
  }

  async function handleSave() {
    setSaving(true)
    setError("")
    try {
      const res = await fetch(editing ? `/api/teams/${editing.id}` : "/api/teams", {
        method: editing ? "PATCH" : "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: form.name, description: form.description, memberIds: [...form.memberIds] }),
      })
      if (!res.ok) {
        const data = await res.json()
        setError(data.error || "Failed to save")
        return
      }
      setDialogOpen(false)
      load()
    } finally {
      setSaving(false)
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return
    setDeleting(true)
    setDeleteError("")
    const res = await fetch(`/api/teams/${deleteTarget.id}`, { method: "DELETE" })
    setDeleting(false)
    if (!res.ok) {
      // 409: an API token of the team still works, and its names are in the message.
      setDeleteError((await res.json().catch(() => ({}))).error ?? "Failed to delete the team.")
      return
    }
    setDeleteTarget(null)
    load()
  }

  if (loading) return <div className="p-6 text-muted-foreground">Loading...</div>

  const userLabel = (u: UserRow) => (u.name ? `${u.name} (${u.email})` : u.email)

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">
          Teams
          <span className="ml-3 text-sm font-normal text-muted-foreground">
            {teams.length} team{teams.length !== 1 && "s"}
          </span>
        </h1>
        <Button size="sm" onClick={openCreate}>
          <Plus className="h-4 w-4 mr-1" />
          Add Team
        </Button>
      </div>

      <p className="text-sm text-muted-foreground">
        A team looks after a set of assets. Assign an asset to a team on the asset page. Everyone can see every asset; which
        teams may change an asset is set in a later release.
      </p>

      <div className="rounded-lg border">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b bg-muted/50 text-left">
              <th className="px-4 py-3 font-medium">Name</th>
              <th className="px-4 py-3 font-medium">Description</th>
              <th className="px-4 py-3 font-medium">Members</th>
              <th className="px-4 py-3 font-medium">Assets</th>
              <th className="px-4 py-3 w-24" />
            </tr>
          </thead>
          <tbody>
            {teams.length === 0 && (
              <tr><td colSpan={5} className="px-4 py-6 text-center text-muted-foreground">No teams yet.</td></tr>
            )}
            {teams.map((team) => (
              <tr
                key={team.id}
                className="border-b last:border-0 hover:bg-muted/50 cursor-pointer"
                onClick={() => router.push(`/teams/${team.id}`)}
              >
                <td className="px-4 py-3 font-medium">{team.name}</td>
                <td className="px-4 py-3 text-muted-foreground">{team.description || "-"}</td>
                <td className="px-4 py-3">
                  {team.memberCount > 0
                    ? team.memberCount
                    : <span className="text-amber-700 dark:text-amber-400" title="Only admins can change this team's assets">None: only admins can change its assets</span>}
                </td>
                <td className="px-4 py-3">{team.assetCount}</td>
                <td className="px-4 py-3 text-right">
                  <div className="flex justify-end gap-1" onClick={(e) => e.stopPropagation()}>
                    <Button variant="ghost" size="sm" onClick={() => openEdit(team)}>
                      <Pencil className="h-3.5 w-3.5" />
                    </Button>
                    <Button variant="ghost" size="sm" onClick={() => setDeleteTarget(team)}>
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{editing ? "Edit Team" : "Add Team"}</DialogTitle>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div className="space-y-1">
              <label className="text-sm font-medium">Name *</label>
              <Input
                value={form.name}
                maxLength={TEAM_NAME_MAX}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="Infrastructure"
              />
            </div>
            <div className="space-y-1">
              <label className="text-sm font-medium">Description</label>
              <Input
                value={form.description}
                maxLength={TEAM_DESCRIPTION_MAX}
                onChange={(e) => setForm({ ...form, description: e.target.value })}
              />
            </div>
            <div className="space-y-1">
              <label className="text-sm font-medium">Members ({form.memberIds.size})</label>
              <div className="max-h-56 space-y-1 overflow-y-auto rounded-md border p-2">
                {users.map((u) => (
                  <label key={u.id} className="flex cursor-pointer items-center gap-2 text-sm">
                    <input type="checkbox" checked={form.memberIds.has(u.id)} onChange={() => toggleMember(u.id)} />
                    <span>{userLabel(u)}</span>
                    <span className="text-xs text-muted-foreground">{u.role}</span>
                  </label>
                ))}
              </div>
              {form.memberIds.size === 0 && (
                <p className="text-xs text-amber-700 dark:text-amber-400">
                  With no members, only admins can change this team&apos;s assets.
                </p>
              )}
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDialogOpen(false)}>Cancel</Button>
            <Button onClick={handleSave} disabled={saving || !form.name.trim()}>
              {saving ? "Saving..." : "Save"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!deleteTarget} onOpenChange={(open) => { if (!open) { setDeleteTarget(null); setDeleteError("") } }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Delete Team</DialogTitle>
            <DialogDescription>
              Delete <span className="font-medium">{deleteTarget?.name}</span>?
              {deleteTarget && deleteTarget.assetCount > 0 && (
                <> Its {deleteTarget.assetCount} asset{deleteTarget.assetCount !== 1 && "s"} stay, with no team, so any operator can change {deleteTarget.assetCount === 1 ? "it" : "them"}.</>
              )}
            </DialogDescription>
          </DialogHeader>
          {deleteError && <p className="text-sm text-destructive">{deleteError}</p>}
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>Cancel</Button>
            <Button variant="destructive" onClick={confirmDelete} disabled={deleting}>
              {deleting ? "Deleting..." : "Delete"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

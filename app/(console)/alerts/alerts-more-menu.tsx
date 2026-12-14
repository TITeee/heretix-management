"use client"

import { useAccess } from "@/components/access/access-provider"
import React, { useState } from "react"
import { useRouter } from "next/navigation"
import Link from "next/link"
import { RefreshCw, Activity, FileDown, MoreHorizontal } from "lucide-react"
import { toast } from "sonner"
import { buttonVariants } from "@/components/ui/button-variants"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { cn } from "@/lib/utils"

/**
 * The Alerts page's occasional, administrative actions: refresh metadata
 * (after a confirmation), the activity log, export VEX. Shared by the list and
 * the old list.
 */
export function AlertsMoreMenu({ hasVex, vexAssetId }: { hasVex: boolean; vexAssetId?: string }) {
  // A viewer reads only: the refresh is not offered.
  const { canWrite } = useAccess()
  const router = useRouter()
  const [loading, setLoading] = useState(false)
  // Refresh Metadata asks first, as Rescan All on the Assets page does.
  const [confirmOpen, setConfirmOpen] = useState(false)

  async function handleRefresh() {
    setLoading(true)
    try {
      const res = await fetch("/api/alerts/refresh", { method: "POST" })
      const data = await res.json()
      if (!res.ok) {
        toast.error(data.error ?? "Update failed.", { style: { background: "#e11d48", color: "#fff", border: "none" } })
        return
      }
      const updated = `${data.updated} alert${data.updated !== 1 ? "s" : ""} updated`
      if (data.failed > 0) {
        // Reporting only the successes would make an unreachable heretix-api look
        // like a run that found nothing to change.
        toast.error(
          `${updated}. ${data.failed} vulnerabilit${data.failed !== 1 ? "ies" : "y"} could not be reached.`,
          { style: { background: "#e11d48", color: "#fff", border: "none" } }
        )
      } else {
        toast.success(`${updated}.`, { style: { background: "#0d9488", color: "#fff", border: "none" } })
      }
      router.refresh()
    } catch {
      toast.error("Update failed.", { style: { background: "#e11d48", color: "#fff", border: "none" } })
    } finally {
      setLoading(false)
    }
  }

  const vexUrl = `/api/vex?download=true${vexAssetId ? `&assetId=${vexAssetId}` : ""}`

  return (
    <div className="flex items-center gap-3">
      {/* These are occasional/administrative actions (metadata refresh runs
          on a daily cron anyway), not part of the core triage workflow —
          tucked into one menu instead of three standing buttons. */}
      <div className="relative group">
        <button
          type="button"
          className={cn(buttonVariants({ variant: "outline", size: "sm" }))}
        >
          <MoreHorizontal className="h-4 w-4" />
          More
        </button>
        <div className="absolute left-0 top-full z-10 mt-1 hidden group-focus-within:flex group-hover:flex flex-col rounded-md border bg-popover shadow-md min-w-40">
          {canWrite && <button
            type="button"
            onClick={() => setConfirmOpen(true)}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-2 text-sm text-left hover:bg-accent rounded-t-md disabled:opacity-50 disabled:pointer-events-none"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
            {loading ? "Updating..." : "Refresh Metadata"}
          </button>}
          <Link href="/alerts/activity" className="flex items-center gap-1.5 px-3 py-2 text-sm text-left hover:bg-accent">
            <Activity className="h-4 w-4" />
            Activity
          </Link>
          <a
            {...(hasVex ? { href: vexUrl } : {})}
            aria-disabled={!hasVex}
            title={!hasVex ? "No ignored alerts with an exportable reason yet" : undefined}
            className={cn(
              "flex items-center gap-1.5 px-3 py-2 text-sm text-left hover:bg-accent rounded-b-md",
              !hasVex && "pointer-events-none opacity-50"
            )}
          >
            <FileDown className="h-4 w-4" />
            Export VEX
          </a>
        </div>
      </div>
      <Dialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Refresh metadata?</DialogTitle>
            <DialogDescription>
              CVSS, severity, EPSS, and KEV are fetched again from heretix-api for every open and
              in-progress alert. No alert is created or resolved; for that, scan the assets. With many
              alerts this can take a while.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <DialogClose render={<Button variant="outline" />}>Cancel</DialogClose>
            <Button onClick={() => { setConfirmOpen(false); void handleRefresh() }}>Refresh</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

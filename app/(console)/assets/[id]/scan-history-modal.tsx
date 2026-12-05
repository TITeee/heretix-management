"use client"

import { parseNoData, splitNoData } from "@/lib/no-data"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { History } from "lucide-react"

type ScanJob = {
  id: string
  status: string
  createdAt: Date
  startedAt: Date | null
  completedAt: Date | null
  newAlerts: number
  heldAlerts: number
  cutPackages: number
  excludedFindings: number
  noDataEcosystems?: unknown
  errorMsg: string | null
}

export function ScanHistoryModal({ scanJobs }: { scanJobs: ScanJob[] }) {
  const [open, setOpen] = useState(false)

  return (
    <>
      <Button variant="ghost" size="sm" className="h-7 px-2 text-xs" onClick={() => setOpen(true)}>
        <History className="h-3 w-3 mr-1" />
        Scan History
      </Button>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Scan History</DialogTitle>
          </DialogHeader>
          <div className="space-y-2 max-h-96 overflow-y-auto">
            {scanJobs.length === 0 ? (
              <p className="text-sm text-muted-foreground text-center py-4">No scans yet.</p>
            ) : (
              scanJobs.map((job) => (
                <div key={job.id} className="flex items-center justify-between text-sm py-2 border-b last:border-0">
                  <div className="space-y-0.5">
                    <div className="text-muted-foreground" suppressHydrationWarning>
                      {new Date(job.createdAt).toLocaleString()}
                    </div>
                    {job.errorMsg && (
                      <div className="text-xs text-destructive">{job.errorMsg}</div>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    {job.newAlerts > 0 && (
                      <span className="text-xs text-destructive">+{job.newAlerts} alerts</span>
                    )}
                    {job.excludedFindings > 0 && (
                      <span
                        className="text-xs text-muted-foreground"
                        title="Findings with no fix coming that the Unfixed Findings setting left out of this scan."
                      >
                        {job.excludedFindings.toLocaleString()} left out
                      </span>
                    )}
                    {job.cutPackages > 0 && (
                      <span
                        className="text-xs text-amber-700 dark:text-amber-400"
                        title="heretix-api matched more findings than it sends for these packages, so only their most severe findings became alerts."
                      >
                        {job.cutPackages} cut
                      </span>
                    )}
                    {splitNoData(parseNoData(job.noDataEcosystems)).notLoaded.length > 0 && (
                      <span
                        className="text-xs text-amber-700 dark:text-amber-400"
                        title={`heretix-api has no data for: ${splitNoData(parseNoData(job.noDataEcosystems)).notLoaded.map((n) => n.ecosystem).join(", ")}. Their packages cannot show findings until it is loaded.`}
                      >
                        {splitNoData(parseNoData(job.noDataEcosystems)).notLoaded.length} not loaded
                      </span>
                    )}
                    {splitNoData(parseNoData(job.noDataEcosystems)).notSearchable.length > 0 && (
                      <span
                        className="text-xs text-amber-700 dark:text-amber-400"
                        title="Runtimes or files the scanner found outside any package manager. heretix has no source to look them up in, so they were not scanned."
                      >
                        {splitNoData(parseNoData(job.noDataEcosystems)).notSearchable.reduce((n, e) => n + e.packages, 0)} not scanned
                      </span>
                    )}
                    {job.heldAlerts > 0 && (
                      <span
                        className="text-xs text-amber-700 dark:text-amber-400"
                        title="An unusually large share of this asset's open alerts stopped being reported although their packages did not change, so the scan resolved none of them."
                      >
                        {job.heldAlerts} kept open
                      </span>
                    )}
                    <Badge
                      variant={
                        job.status === "completed"
                          ? "outline"
                          : job.status === "failed"
                          ? "destructive"
                          : "secondary"
                      }
                    >
                      {job.status}
                    </Badge>
                  </div>
                </div>
              ))
            )}
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}

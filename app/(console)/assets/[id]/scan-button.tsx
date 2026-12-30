"use client"

import { useEffect, useState } from "react"
import { useRouter } from "next/navigation"
import { Button } from "@/components/ui/button"
import { ScanLine } from "lucide-react"
import { toast } from "sonner"

const POLL_MS = 2000

/** `state`: the asset's scan as the page was rendered, e.g. one an import started. */
export function ScanButton({ assetId, state }: { assetId: string; state: "waiting" | "running" | null }) {
  const router = useRouter()
  const [loading, setLoading] = useState(false)

  // A scan started elsewhere: refresh the page as it starts and when it ends.
  useEffect(() => {
    if (!state) return
    const timer = setInterval(async () => {
      try {
        const res = await fetch(`/api/assets/${assetId}/scan`)
        if (res.ok && (await res.json()).state !== state) router.refresh()
      } catch {
        // The server may be restarting; ask again.
      }
    }, POLL_MS)
    return () => clearInterval(timer)
  }, [assetId, state, router])

  const scanning = loading || state !== null

  async function handleScan() {
    setLoading(true)
    try {
      const res = await fetch(`/api/assets/${assetId}/scan`, { method: "POST" })
      const data = await res.json()
      if (!res.ok) {
        toast.error(data.error ?? "Scan failed.", { style: { background: "#e11d48", color: "#fff", border: "none" } })
        return
      }
      toast.success(`Scan complete. ${data.newAlerts} new alert${data.newAlerts !== 1 ? "s" : ""} detected.`, { style: { background: "#0d9488", color: "#fff", border: "none" } })
      router.refresh()
    } finally {
      setLoading(false)
    }
  }

  return (
    <Button size="sm" onClick={handleScan} disabled={scanning} title="Checks this asset against heretix-api and updates its alerts: new findings, resolved ones, and their severity, KEV, CVSS and fixed version.">
      <ScanLine className="mr-1 h-4 w-4" />
      {scanning ? "Scanning..." : "Run Scan"}
    </Button>
  )
}

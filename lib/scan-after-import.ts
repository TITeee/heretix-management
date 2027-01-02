import { createAuditLog } from "@/lib/audit"
import { logger } from "@/lib/logger"
import { runQueuedScan, type ScanResult } from "@/lib/scan"
import { areAutoScansPaused } from "@/lib/scan-pause"
import { scanQueue } from "@/lib/scan-queue"

export const SCAN_PAUSED = {
  paused: true,
  message: "Automatic scans are paused in heretix-management's Settings, so this asset was not scanned.",
} as const

/** What the audit log says a scan did. */
export function scanAuditDetail({ newAlerts, resolvedAlerts, heldAlerts, cutPackages }: ScanResult): string {
  return `new alerts: ${newAlerts}, resolved: ${resolvedAlerts}${heldAlerts ? `, held: ${heldAlerts}` : ""}${cutPackages ? `, packages cut: ${cutPackages}` : ""}`
}

/**
 * Every import is followed by a scan of its asset, so its alerts match what was just imported.
 * It runs in the background: the import answers at once, and its answer says nothing of what
 * the scan finds, which an import token may not read.
 *
 * An asset has at most one scan waiting: that one reads the packages when it starts, so it
 * covers every import made before then, and importing over and over cannot fill the queue. An
 * import made while the asset is being scanned gets another scan after it.
 *
 * The queue is in memory. A scan still waiting when the server stops is not run; the next
 * scheduled scan covers it. A scan that fails is in the asset's scan history.
 *
 * A package added by hand is followed by the same scan: until it ran, the package would show no
 * findings, which reads as "not affected". `cause` is what the audit log says started it.
 */
export async function queueScanAfterImport(
  asset: { id: string; name: string; hostname: string },
  audit: { userId: string | null; userEmail: string },
  cause: "an import" | "adding a package" = "an import",
): Promise<{ queued: true } | typeof SCAN_PAUSED> {
  if (await areAutoScansPaused()) return SCAN_PAUSED
  if (scanQueue().stateOf(asset.id) !== "waiting") void scanInBackground(asset, audit, cause)
  return { queued: true }
}

async function scanInBackground(
  asset: { id: string; name: string; hostname: string },
  audit: { userId: string | null; userEmail: string },
  cause: string,
): Promise<void> {
  try {
    // Asked again when its turn comes: someone may have paused scans while it waited.
    const result = await runQueuedScan(asset.id, async () => !(await areAutoScansPaused()))
    if (!result) return
    await createAuditLog({
      ...audit,
      action: "asset_scanned", target: asset.name || asset.hostname,
      detail: `${scanAuditDetail(result)} (after ${cause})`,
    })
  } catch (err) {
    logger.warn(`scan after ${cause} failed`, { assetId: asset.id, error: err instanceof Error ? err.message : String(err) })
  }
}

import { NextRequest, NextResponse } from "next/server"
import { authenticate } from "@/lib/api-auth"
import { auditIdentity } from "@/lib/api-token"
import { auth } from "@/lib/auth"
import { scanAsset } from "@/lib/scan"
import { scanAuditDetail } from "@/lib/scan-after-import"
import { scanQueue } from "@/lib/scan-queue"
import { prisma } from "@/lib/db"
import { createAuditLog } from "@/lib/audit"
import { demoModeBlocked } from "@/lib/demo-mode"

/** Whether a scan of the asset waits its turn or runs, for the asset page to refresh when it ends. */
export async function GET(
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  return NextResponse.json({ state: scanQueue().stateOf((await params).id) })
}

export async function POST(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const blocked = demoModeBlocked()
  if (blocked) return blocked
  const authResult = await authenticate(req, ["scan"])
  if ("response" in authResult) return authResult.response

  const { id: assetId } = await params

  try {
    const asset = await prisma.asset.findUnique({ where: { id: assetId }, select: { name: true, hostname: true } })
    const { newAlerts, resolvedAlerts, heldAlerts, cutPackages } = await scanAsset(assetId)
    await createAuditLog({
      ...auditIdentity(authResult.actor),
      action: "asset_scanned", target: asset?.name || asset?.hostname,
      detail: scanAuditDetail({ newAlerts, resolvedAlerts, heldAlerts, cutPackages }),
    })
    return NextResponse.json({ newAlerts, resolvedAlerts, heldAlerts, cutPackages })
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Unknown error"
    if (msg.includes("Asset not found")) {
      return NextResponse.json({ error: msg }, { status: 404 })
    }
    return NextResponse.json({ error: msg }, { status: 500 })
  }
}

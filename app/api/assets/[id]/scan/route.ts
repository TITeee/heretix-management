import { NextRequest, NextResponse } from "next/server"
import { assetChangeDenied } from "@/lib/team-access"
import { authenticate } from "@/lib/api-auth"
import { auditIdentity } from "@/lib/api-token"
import { scanAsset } from "@/lib/scan"
import { prisma } from "@/lib/db"
import { createAuditLog } from "@/lib/audit"
import { demoModeBlocked } from "@/lib/demo-mode"

export async function POST(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const blocked = demoModeBlocked()
  if (blocked) return blocked
  const authResult = await authenticate(req, ["scan"])
  if ("response" in authResult) return authResult.response

  const { id: assetId } = await params

  // A scan only re-reads an asset, so a session is not limited by team; a token with a team
  // keeps to its own team's assets.
  if (authResult.actor.via === "token") {
    const owner = await prisma.asset.findUnique({ where: { id: assetId }, select: { teamId: true } })
    const denied = await assetChangeDenied(authResult.actor, "assets.scan", owner?.teamId ?? null)
    if (denied) return denied
  }

  try {
    const asset = await prisma.asset.findUnique({ where: { id: assetId }, select: { name: true, hostname: true } })
    const { newAlerts, resolvedAlerts, heldAlerts, cutPackages } = await scanAsset(assetId)
    await createAuditLog({
      ...auditIdentity(authResult.actor),
      action: "asset_scanned", target: asset?.name || asset?.hostname,
      detail: `new alerts: ${newAlerts}, resolved: ${resolvedAlerts}${heldAlerts ? `, held: ${heldAlerts}` : ""}${cutPackages ? `, packages cut: ${cutPackages}` : ""}`,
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

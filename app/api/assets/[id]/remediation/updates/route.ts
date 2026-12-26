import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { withApiErrorHandling } from "@/lib/api-handler"
import { loadMicrosoftUpdates } from "@/lib/microsoft-updates-data"
import { loadRemediation } from "@/lib/remediation-data"

/**
 * The Microsoft updates (KB) that bring the asset's products to the builds its remediation plan
 * asks for. Apart from the plan itself, since heretix-api is asked for them: the Remediation tab
 * shows the plan at once and adds these when they arrive.
 */
export const GET = withApiErrorHandling("assets.remediation.updates", async (
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const { id } = await params
  const asset = await prisma.asset.findUnique({ where: { id }, select: { id: true } })
  if (!asset) return NextResponse.json({ error: "Asset not found" }, { status: 404 })

  const { plan, acceptedWithFix } = await loadRemediation(id)
  return NextResponse.json({ updates: await loadMicrosoftUpdates(id, [...plan.actions, ...acceptedWithFix]) })
})

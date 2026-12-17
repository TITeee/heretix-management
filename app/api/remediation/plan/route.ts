import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { authenticate } from "@/lib/api-auth"
import { auditIdentity } from "@/lib/api-token"
import { createAuditLog } from "@/lib/audit"
import { withApiErrorHandling } from "@/lib/api-handler"
import { loadPlanDocument } from "@/lib/remediation-plan-data"
import { planData } from "@/lib/remediation-plan-json"

/**
 * An asset's OS updates as data, for heretix-cli remediate (lib/remediation-plan-json.ts): the
 * packages to upgrade, the version each must reach, what restarts, and no command. By hostname,
 * which is what the cli knows of the host. Needs a token with the `remediate` scope (or a session).
 * Workarounds are not read: they are for people, in the Markdown plan.
 */
export const GET = withApiErrorHandling("remediation.plan", async (req: NextRequest) => {
  const authResult = await authenticate(req, ["remediate"])
  if ("response" in authResult) return authResult.response

  const hostname = req.nextUrl.searchParams.get("hostname")?.trim()
  if (!hostname) return NextResponse.json({ error: "hostname is required" }, { status: 400 })

  const asset = await prisma.asset.findUnique({ where: { hostname }, select: { id: true, assetType: true } })
  if (!asset) return NextResponse.json({ error: "Asset not found" }, { status: 404 })
  if (asset.assetType === "docker_image") {
    return NextResponse.json({ error: "An image is updated by building it again, not by a command on it" }, { status: 400 })
  }

  const doc = await loadPlanDocument(asset.id, async () => null)
  if (!doc) return NextResponse.json({ error: "Asset not found" }, { status: 404 })
  const data = planData(doc, asset.id)

  await createAuditLog({
    ...auditIdentity(authResult.actor),
    action: "remediation_plan_fetched",
    target: doc.asset.name || doc.asset.hostname,
    detail: `${data.steps.length} step(s), ${doc.alertCount} finding(s)`,
  })
  return NextResponse.json(data, { headers: { "Cache-Control": "no-store" } })
})

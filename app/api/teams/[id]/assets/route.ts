import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { createAuditLog } from "@/lib/audit"
import { withApiErrorHandling } from "@/lib/api-handler"
import { requireAdmin } from "@/lib/write-auth"
import { readJsonBody, stringList } from "@/lib/request-body"

/**
 * Put assets in a team, or take them out. Admin only, as is setting one asset's team.
 * Body: `{ "action": "add" | "remove", "assetIds": [...] }`. Adding moves an asset from the team
 * it was in; removing leaves it with no team, and only touches the assets that are in this team.
 */
export const POST = withApiErrorHandling("teams.assets.update", async (
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const gate = await requireAdmin("teams.assets.update")
  if ("response" in gate) return gate.response
  const { session } = gate

  const { id } = await params
  const body = await readJsonBody(req)
  const assetIds = stringList(body.assetIds)
  if (!assetIds) return NextResponse.json({ error: "assetIds must be a non-empty array of asset ids" }, { status: 400 })
  if (body.action !== "add" && body.action !== "remove") {
    return NextResponse.json({ error: "action must be add or remove" }, { status: 400 })
  }
  const team = await prisma.team.findUnique({ where: { id }, select: { name: true } })
  if (!team) return NextResponse.json({ error: "Not found" }, { status: 404 })

  const { count } = body.action === "add"
    ? await prisma.asset.updateMany({ where: { id: { in: assetIds } }, data: { teamId: id } })
    : await prisma.asset.updateMany({ where: { id: { in: assetIds }, teamId: id }, data: { teamId: null } })
  await createAuditLog({
    userId: session.user.id, userEmail: session.user.email,
    action: "team_assets_changed", target: team.name,
    detail: `${body.action === "add" ? "added" : "removed"}: ${count}`,
  })
  return NextResponse.json({ changed: count })
})

import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { createAuditLog } from "@/lib/audit"
import { withApiErrorHandling } from "@/lib/api-handler"
import { readJsonBody } from "@/lib/request-body"
import { memberIdList, teamDescription, teamNameProblem } from "@/lib/teams"

/** Rename a team, change its description, or replace its members (`memberIds`). Admin only. */
export const PATCH = withApiErrorHandling("teams.update", async (
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  if (session.user.role !== "admin") return NextResponse.json({ error: "Forbidden" }, { status: 403 })

  const { id } = await params
  const body = await readJsonBody(req)
  const existing = await prisma.team.findUnique({ where: { id }, select: { name: true } })
  if (!existing) return NextResponse.json({ error: "Not found" }, { status: 404 })

  const data: { name?: string; description?: string | null } = {}
  if (body.name !== undefined) {
    const name = teamNameProblem(body.name)
    if ("error" in name) return NextResponse.json({ error: name.error }, { status: 400 })
    if (name.name !== existing.name && await prisma.team.findUnique({ where: { name: name.name } })) {
      return NextResponse.json({ error: "A team with this name already exists" }, { status: 409 })
    }
    data.name = name.name
  }
  if (body.description !== undefined) {
    const description = teamDescription(body.description)
    if ("error" in description) return NextResponse.json({ error: description.error }, { status: 400 })
    data.description = description.description
  }
  let memberIds: string[] | undefined
  if (body.memberIds !== undefined) {
    const members = memberIdList(body.memberIds)
    if ("error" in members) return NextResponse.json({ error: members.error }, { status: 400 })
    if (await prisma.user.count({ where: { id: { in: members.ids } } }) !== members.ids.length) {
      return NextResponse.json({ error: "A member is not a user" }, { status: 400 })
    }
    memberIds = members.ids
  }

  const team = await prisma.$transaction(async (tx) => {
    if (memberIds) {
      await tx.teamMember.deleteMany({ where: { teamId: id, userId: { notIn: memberIds } } })
      await tx.teamMember.createMany({ data: memberIds.map((userId) => ({ teamId: id, userId })), skipDuplicates: true })
    }
    return tx.team.update({ where: { id }, data, select: { id: true, name: true, description: true } })
  })
  await createAuditLog({
    userId: session.user.id, userEmail: session.user.email,
    action: "team_updated", target: team.name,
    detail: [...Object.keys(data), ...(memberIds ? [`members: ${memberIds.length}`] : [])].join(", ") || undefined,
  })
  return NextResponse.json(team)
})

/**
 * Delete a team. Its assets stay, unassigned. Admin only. Refused (409, with the tokens' names)
 * while an API token of the team still works: deleting it would stop that CI without a word, so
 * the admin revokes the token first. A revoked or expired token loses its team and is marked so.
 */
export const DELETE = withApiErrorHandling("teams.delete", async (
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  if (session.user.role !== "admin") return NextResponse.json({ error: "Forbidden" }, { status: 403 })

  const { id } = await params
  const team = await prisma.team.findUnique({ where: { id }, select: { name: true, _count: { select: { assets: true } } } })
  if (!team) return NextResponse.json({ error: "Not found" }, { status: 404 })
  const live = await prisma.$transaction(async (tx) => {
    const live = await tx.apiToken.findMany({
      where: { teamId: id, revokedAt: null, expiresAt: { gt: new Date() } },
      select: { name: true },
      orderBy: { name: "asc" },
    })
    if (live.length > 0) return live
    await tx.apiToken.updateMany({ where: { teamId: id }, data: { teamRemoved: true } })
    await tx.team.delete({ where: { id } })
    return []
  })
  if (live.length > 0) {
    const names = live.map((t) => t.name)
    return NextResponse.json(
      { error: `This team's API tokens still work: ${names.join(", ")}. Revoke them under Settings → Access Tokens first.`, tokens: names },
      { status: 409 },
    )
  }
  await createAuditLog({
    userId: session.user.id, userEmail: session.user.email,
    action: "team_deleted", target: team.name, detail: `assets left unassigned: ${team._count.assets}`,
  })
  return NextResponse.json({ ok: true })
})

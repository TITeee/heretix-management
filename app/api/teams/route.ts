import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { createAuditLog } from "@/lib/audit"
import { withApiErrorHandling } from "@/lib/api-handler"
import { readJsonBody } from "@/lib/request-body"
import { memberIdList, teamDescription, teamNameProblem } from "@/lib/teams"

/**
 * The teams. Everyone signed in gets the list (a filter and a picker need the names); the
 * members are named for an admin only.
 */
export const GET = withApiErrorHandling("teams.list", async () => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const teams = await prisma.team.findMany({
    orderBy: { name: "asc" },
    select: {
      id: true, name: true, description: true,
      _count: { select: { members: true, assets: true } },
      members: session.user.role === "admin" ? { select: { userId: true } } : false,
    },
  })
  return NextResponse.json(teams.map(({ members, _count, ...t }) => ({
    ...t,
    memberCount: _count.members,
    assetCount: _count.assets,
    ...(members && { memberIds: members.map((m) => m.userId) }),
  })))
})

export const POST = withApiErrorHandling("teams.create", async (req: NextRequest) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  if (session.user.role !== "admin") return NextResponse.json({ error: "Forbidden" }, { status: 403 })

  const body = await readJsonBody(req)
  const name = teamNameProblem(body.name)
  if ("error" in name) return NextResponse.json({ error: name.error }, { status: 400 })
  const description = teamDescription(body.description ?? null)
  if ("error" in description) return NextResponse.json({ error: description.error }, { status: 400 })
  const members = body.memberIds === undefined ? { ids: [] } : memberIdList(body.memberIds)
  if ("error" in members) return NextResponse.json({ error: members.error }, { status: 400 })

  if (await prisma.team.findUnique({ where: { name: name.name } })) {
    return NextResponse.json({ error: "A team with this name already exists" }, { status: 409 })
  }
  const found = await prisma.user.count({ where: { id: { in: members.ids } } })
  if (found !== members.ids.length) return NextResponse.json({ error: "A member is not a user" }, { status: 400 })

  const team = await prisma.team.create({
    data: {
      name: name.name,
      description: description.description,
      members: { create: members.ids.map((userId) => ({ userId })) },
    },
    select: { id: true, name: true, description: true },
  })
  await createAuditLog({
    userId: session.user.id, userEmail: session.user.email,
    action: "team_created", target: team.name, detail: `members: ${members.ids.length}`,
  })
  return NextResponse.json(team, { status: 201 })
})

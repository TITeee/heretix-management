import { NextResponse } from "next/server"
import type { Session } from "next-auth"
import { prisma } from "@/lib/db"
import { createAuditLog } from "@/lib/audit"
import { requireWriter } from "@/lib/write-auth"
import { auditIdentity, type Actor } from "@/lib/api-token"
import { canEditAsset } from "@/lib/permissions"

/**
 * Who may change an asset. An admin may change any. An operator may change the assets of the
 * teams they are in and the assets that have no team. Reading is never limited by team.
 */

/** The ids of the teams a user is not in: the teams whose assets they may not change. Empty for an admin. */
export async function teamsClosedTo(session: Session): Promise<string[]> {
  if (session.user.role === "admin") return []
  const [teams, mine] = await Promise.all([
    prisma.team.findMany({ select: { id: true } }),
    prisma.teamMember.findMany({ where: { userId: session.user.id }, select: { teamId: true } }),
  ])
  const own = mine.map((m) => m.teamId)
  return teams.map((t) => t.id).filter((id) => !canEditAsset(session.user.role, own, id))
}

/** The names of these teams, in order, for a refusal's message. */
async function teamNames(ids: Iterable<string>): Promise<string[]> {
  const teams = await prisma.team.findMany({ where: { id: { in: [...ids] } }, select: { name: true }, orderBy: { name: "asc" } })
  return teams.map((t) => t.name)
}

/**
 * The 403 for a request that names things of teams the user is not in, recorded in the audit
 * log as `access_denied`. The message says how many and which teams, so the user can narrow the
 * request (the Alerts list's Team filter) instead of guessing.
 */
async function deny(
  session: Session,
  route: string,
  what: { noun: "asset" | "alert"; blocked: number; total: number; teams: string[] },
): Promise<{ response: NextResponse }> {
  const { noun, blocked, total, teams } = what
  const where = noun === "asset" ? "belong" : "are on assets of"
  const error = total === 1
    ? `Forbidden: this ${noun} ${noun === "asset" ? "belongs to" : "is on an asset of"} team ${teams.join(", ")}, which you are not in`
    : `Forbidden: ${blocked.toLocaleString("en-US")} of the ${total.toLocaleString("en-US")} ${noun}s ${where} ${teams.length === 1 ? "a team" : "teams"} you are not in (${teams.join(", ")}). Nothing was changed.`
  await createAuditLog({
    userId: session.user.id,
    userEmail: session.user.email,
    action: "access_denied",
    target: route,
    detail: `role: ${session.user.role}; ${noun}s of other teams: ${blocked} of ${total} (${teams.join(", ")})`,
  })
  return { response: NextResponse.json({ error, blocked: { count: blocked, teams } }, { status: 403 }) }
}

/**
 * Like requireWriter, and also refuses when any of the assets belongs to a team the user is not
 * in. All or nothing: one asset refused refuses the request. An id that is no asset is ignored
 * (the route answers 404 itself).
 */
export async function requireAssetWriter(route: string, assetIds: string[]): Promise<{ session: Session } | { response: NextResponse }> {
  const gate = await requireWriter(route)
  if ("response" in gate) return gate
  const closed = await teamsClosedTo(gate.session)
  if (closed.length === 0 || assetIds.length === 0) return gate
  const ids = [...new Set(assetIds)]
  const blocked = await prisma.asset.findMany({ where: { id: { in: ids }, teamId: { in: closed } }, select: { teamId: true } })
  if (blocked.length === 0) return gate
  const teams = await teamNames(new Set(blocked.map((a) => a.teamId as string)))
  return deny(gate.session, route, { noun: "asset", blocked: blocked.length, total: ids.length, teams })
}

/** requireAssetWriter for a request that names alerts: the assets they belong to are judged. */
export async function requireAlertWriter(route: string, alertIds: string[]): Promise<{ session: Session } | { response: NextResponse }> {
  const gate = await requireWriter(route)
  if ("response" in gate) return gate
  const closed = await teamsClosedTo(gate.session)
  if (closed.length === 0 || alertIds.length === 0) return gate
  const ids = [...new Set(alertIds)]
  // Counted per asset, so a view of hundreds of thousands of alerts comes back as a few rows.
  const perAsset = new Map<string, number>()
  const CHUNK = 5000
  for (let i = 0; i < ids.length; i += CHUNK) {
    const rows = await prisma.alert.groupBy({
      by: ["assetId"],
      where: { id: { in: ids.slice(i, i + CHUNK) }, asset: { teamId: { in: closed } } },
      _count: { _all: true },
    })
    for (const r of rows) perAsset.set(r.assetId, (perAsset.get(r.assetId) ?? 0) + r._count._all)
  }
  if (perAsset.size === 0) return gate
  const blocked = [...perAsset.values()].reduce((a, b) => a + b, 0)
  const assets = await prisma.asset.findMany({ where: { id: { in: [...perAsset.keys()] } }, select: { teamId: true } })
  const teams = await teamNames(new Set(assets.map((a) => a.teamId as string)))
  return deny(gate.session, route, { noun: "alert", blocked, total: ids.length, teams })
}

/**
 * For the routes that take a token as well as a session: null when the actor may change an asset
 * of this team (null: no team), else the 403 to send. A token with a team changes that team's
 * assets and those with no team; a token with none is not limited. A session user is judged as
 * by requireAssetWriter.
 */
export async function assetChangeDenied(
  actor: Actor,
  route: string,
  assetTeamId: string | null,
): Promise<NextResponse | null> {
  if (assetTeamId === null) return null
  let allowed: boolean
  if (actor.via === "token") {
    allowed = actor.teamId === null || actor.teamId === assetTeamId
  } else {
    const user = await prisma.user.findUnique({
      where: { id: actor.userId },
      select: { role: true, teams: { where: { teamId: assetTeamId }, select: { teamId: true } } },
    })
    allowed = !!user && canEditAsset(user.role, user.teams.map((t) => t.teamId), assetTeamId)
  }
  if (allowed) return null
  const [team] = await teamNames([assetTeamId])
  await createAuditLog({ ...auditIdentity(actor), action: "access_denied", target: route, detail: `asset of team ${team}` })
  const error = actor.via === "token"
    ? `Forbidden: this asset belongs to team ${team}, not to this token's team`
    : `Forbidden: this asset belongs to team ${team}, which you are not in`
  return NextResponse.json(
    { error, blocked: { count: 1, teams: [team] } },
    { status: 403 },
  )
}

/**
 * The team a new asset is created in, from a request's `teamId`, or the 400/403 to send. A token
 * with a team always creates in its team (the request cannot pick another); a token with none,
 * in none. A session user picks one of their own teams (an admin, any team), or none.
 */
export async function newAssetTeam(actor: Actor, requested: unknown): Promise<{ teamId: string | null } | { response: NextResponse }> {
  if (actor.via === "token") return { teamId: actor.teamId }
  if (requested === undefined || requested === null || requested === "") return { teamId: null }
  if (typeof requested !== "string" || !(await prisma.team.findUnique({ where: { id: requested }, select: { id: true } }))) {
    return { response: NextResponse.json({ error: "Unknown team" }, { status: 400 }) }
  }
  const user = await prisma.user.findUnique({
    where: { id: actor.userId },
    select: { role: true, teams: { where: { teamId: requested }, select: { teamId: true } } },
  })
  if (!user || !canEditAsset(user.role, user.teams.map((t) => t.teamId), requested)) {
    return { response: NextResponse.json({ error: "Forbidden: you can only create assets in your own teams" }, { status: 403 }) }
  }
  return { teamId: requested }
}

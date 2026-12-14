import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import bcrypt from "bcryptjs"
import { createAuditLog } from "@/lib/audit"
import { withApiErrorHandling } from "@/lib/api-handler"
import { readJsonBody } from "@/lib/request-body"
import { passwordProblem } from "@/lib/password"
import { isRole } from "@/lib/permissions"

export const GET = withApiErrorHandling("users.list", async () => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  if (session.user.role !== "admin") return NextResponse.json({ error: "Forbidden" }, { status: 403 })

  const users = await prisma.user.findMany({
    select: { id: true, email: true, name: true, role: true, createdAt: true, teams: { select: { team: { select: { name: true } } } } },
    orderBy: { createdAt: "asc" },
  })
  return NextResponse.json(users.map(({ teams, ...u }) => ({ ...u, teams: teams.map((t) => t.team.name).sort() })))
})

export const POST = withApiErrorHandling("users.create", async (req: NextRequest) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  if (session.user.role !== "admin") return NextResponse.json({ error: "Forbidden" }, { status: 403 })

  const { email, password, name, role } = await readJsonBody(req)

  if (!email || !password) {
    return NextResponse.json({ error: "Email and password are required" }, { status: 400 })
  }
  const problem = passwordProblem(password)
  if (problem) return NextResponse.json({ error: problem }, { status: 400 })
  if (role && !isRole(role)) {
    return NextResponse.json({ error: "Invalid role" }, { status: 400 })
  }

  const existing = await prisma.user.findUnique({ where: { email } })
  if (existing) {
    return NextResponse.json({ error: "Email already in use" }, { status: 409 })
  }

  const hash = await bcrypt.hash(password, 12)
  const user = await prisma.user.create({
    data: { email, password: hash, name: name || null, role: role || "operator" },
    select: { id: true, email: true, name: true, role: true, createdAt: true },
  })
  await createAuditLog({
    userId: session.user.id, userEmail: session.user.email,
    action: "user_created", target: email,
    detail: `role: ${role || "operator"}`,
  })
  return NextResponse.json(user, { status: 201 })
})

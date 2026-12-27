import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { createAuditLog } from "@/lib/audit"
import { recalculateDueDates } from "@/lib/sla-dates"

export async function POST(req: NextRequest) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  if (session.user?.role !== "admin") return NextResponse.json({ error: "Forbidden" }, { status: 403 })

  const updated = await recalculateDueDates()
  const total = await prisma.alert.count({ where: { status: { in: ["open", "in_progress"] } } })

  await createAuditLog({
    userId: session.user.id, userEmail: session.user.email,
    action: "sla_recalculated", detail: `alerts: ${updated}`,
  })

  return NextResponse.json({ updated, total })
}

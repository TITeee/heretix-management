import { NextResponse } from "next/server"
import type { Session } from "next-auth"
import { auth } from "@/lib/auth"
import { createAuditLog } from "@/lib/audit"
import { canWrite } from "@/lib/permissions"

/**
 * The session of a request that changes something, or the response to send: 401 without a
 * session, 403 for a role that only reads (recorded in the audit log as `access_denied`, with the
 * route and the role). `route` is the route's name as its error handling knows it ("alerts.update").
 */
export async function requireWriter(route: string): Promise<{ session: Session } | { response: NextResponse }> {
  const session = await auth()
  if (!session) return { response: NextResponse.json({ error: "Unauthorized" }, { status: 401 }) }
  if (!canWrite(session.user.role)) {
    await createAuditLog({
      userId: session.user.id,
      userEmail: session.user.email,
      action: "access_denied",
      target: route,
      detail: `role: ${session.user.role}`,
    })
    return { response: NextResponse.json({ error: "Forbidden: your role can only read" }, { status: 403 }) }
  }
  return { session }
}

/**
 * The session of a request only an admin may make, or the response to send: 401 without a
 * session, 403 for any other role (recorded in the audit log as `access_denied`).
 */
export async function requireAdmin(route: string): Promise<{ session: Session } | { response: NextResponse }> {
  const session = await auth()
  if (!session) return { response: NextResponse.json({ error: "Unauthorized" }, { status: 401 }) }
  if (session.user.role !== "admin") {
    await createAuditLog({
      userId: session.user.id,
      userEmail: session.user.email,
      action: "access_denied",
      target: route,
      detail: `role: ${session.user.role}`,
    })
    return { response: NextResponse.json({ error: "Forbidden: only an admin can do this" }, { status: 403 }) }
  }
  return { session }
}

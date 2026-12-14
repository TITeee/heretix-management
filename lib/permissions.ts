/**
 * What each role may do. Client-safe: the pages use it to hide what a role cannot do, and the
 * routes (lib/write-auth.ts) refuse it, which is what actually holds.
 *
 *  - admin: everything, including users, access tokens, settings and the audit log.
 *  - operator: everything but those, on the assets of the teams they are in and the assets
 *    with no team. Tags are managed by an admin.
 *  - viewer: reads only.
 */
export const ROLES = ["admin", "operator", "viewer"] as const
export type Role = (typeof ROLES)[number]

export function isRole(value: unknown): value is Role {
  return typeof value === "string" && (ROLES as readonly string[]).includes(value)
}

/** Whether a role may change anything. An unknown role may not: it is refused, not trusted. */
export function canWrite(role: string | null | undefined): boolean {
  return role === "admin" || role === "operator"
}

/**
 * Whether a user may change an asset of this team (null: no team). The one rule both the routes
 * (lib/team-access.ts) and the pages use, so a button shown is a change the route allows.
 */
export function canEditAsset(role: string | null | undefined, myTeamIds: readonly string[], assetTeamId: string | null | undefined): boolean {
  if (role === "admin") return true
  if (!canWrite(role)) return false
  return !assetTeamId || myTeamIds.includes(assetTeamId)
}

export const ROLE_LABELS: Record<Role, string> = { admin: "Admin", operator: "Operator", viewer: "Viewer" }

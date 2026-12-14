import { prisma } from "@/lib/db"
import { canEditAsset, canWrite } from "@/lib/permissions"
import type { WriteMode } from "@/components/access/write-gate"

/**
 * How an asset's page shows its controls to this user, and why they are locked. Server side, with
 * the same rule as the routes (canEditAsset).
 */
export async function assetWriteMode(
  user: { id: string; role: string } | undefined,
  asset: { teamId: string | null; team?: { name: string } | null },
): Promise<{ mode: WriteMode; reason?: string }> {
  if (!user || !canWrite(user.role)) return { mode: "hidden" }
  const mine = await prisma.teamMember.findMany({ where: { userId: user.id }, select: { teamId: true } })
  if (canEditAsset(user.role, mine.map((m) => m.teamId), asset.teamId)) return { mode: "edit" }
  return {
    mode: "locked",
    reason: `This asset belongs to team ${asset.team?.name ?? "another team"}, which you are not in. You can read it; its team and admins make the changes.`,
  }
}

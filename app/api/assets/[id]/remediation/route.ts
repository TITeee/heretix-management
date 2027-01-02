import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { withApiErrorHandling } from "@/lib/api-handler"
import { summarizeGroup, summarizePlan } from "@/lib/remediation"
import { loadRemediation } from "@/lib/remediation-data"
import { parseNewestBase } from "@/lib/newest-base"
import { noteFor, type ShownNote } from "@/lib/update-notes"

/**
 * The asset's open and in-progress alerts grouped into remediation actions and
 * no-fix groups (see lib/remediation.ts), as counts only. The alerts inside a
 * group are read a page at a time from ./alerts: a group can hold tens of
 * thousands of them.
 *
 * acceptedWithFix groups, the same way, the alerts ignored as accepted risk
 * that now have a fixed version. They are only pointed out: an acceptance made
 * by hand may rest on more than the missing fix, so it is never reopened
 * automatically (unlike one made with reopenOnFix, which a scan reopens).
 */
export const GET = withApiErrorHandling("assets.remediation", async (
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const { id } = await params
  const asset = await prisma.asset.findUnique({ where: { id }, select: { id: true, updateNotes: true, newestBase: true, inventoryAt: true } })
  if (!asset) return NextResponse.json({ error: "Asset not found" }, { status: 404 })

  const { plan, acceptedWithFix } = await loadRemediation(id)
  // What heretix-cli last said of these updates on the host, by the key of the change.
  const now = new Date()
  const hostNotes: Record<string, ShownNote> = {}
  for (const a of plan.actions) {
    const note = noteFor(a, asset.updateNotes, now)
    if (note) hostNotes[a.key] = note
  }
  const newestBase = parseNewestBase(asset.newestBase)
  return NextResponse.json({
    plan: summarizePlan(plan),
    // The image's base as of its last SBOM, for what a rebuild clears; null when it was not looked up.
    newestBase: newestBase && { name: newestBase.name, built: newestBase.built, checkedAt: asset.inventoryAt, compared: newestBase.left !== null },
    hostNotes,
    acceptedWithFix: acceptedWithFix.map(summarizeGroup),
  })
})

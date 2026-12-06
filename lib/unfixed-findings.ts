import { prisma } from "@/lib/db"
import { RESOLVE_REASONS } from "@/lib/scan-resolve"

/**
 * The "Unfixed Findings" setting: leave out findings that have no fixed version and that
 * the vendor has deferred, will not fix or no longer supports. heretix-api decides which
 * (batch search `excludeUnfixed`: never one on CISA KEV or rated Critical or High by the
 * vendor) and names them, so a scan can resolve their open alerts at once.
 *
 * Off unless switched on: it hides vulnerabilities that are still there.
 */
export const EXCLUDE_UNFIXED_FINDINGS_KEY = "EXCLUDE_UNFIXED_FINDINGS"

/** Why a scan resolved a left-out alert. Nothing was fixed (see NOT_A_FIX_REASONS in lib/scan-resolve.ts). */
export const UNFIXED_LEFT_OUT_REASON = RESOLVE_REASONS.unfixed_left_out

export async function isUnfixedExclusionOn(): Promise<boolean> {
  const row = await prisma.setting.findUnique({ where: { key: EXCLUDE_UNFIXED_FINDINGS_KEY }, select: { value: true } })
  return row?.value === "true"
}

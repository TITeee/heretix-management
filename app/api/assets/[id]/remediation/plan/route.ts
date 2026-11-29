import { NextRequest, NextResponse } from "next/server"
import { auth } from "@/lib/auth"
import { withApiErrorHandling } from "@/lib/api-handler"
import { createAuditLog } from "@/lib/audit"
import { loadPlanDocument } from "@/lib/remediation-plan-data"
import { renderPlanMarkdown } from "@/lib/remediation-plan-md"
import { renderPlanScript, scriptableItems } from "@/lib/remediation-plan-sh"

/** A file name part from a hostname: letters, digits, dots and dashes only. */
function fileSafe(s: string): string {
  return s.replace(/[^A-Za-z0-9.-]+/g, "_").slice(0, 80) || "asset"
}

/**
 * The asset's remediation plan as a work procedure (lib/remediation-plan.ts): `format=md` is the
 * Markdown plan for people, every step; `format=sh` the OS updates of a host as a shell script
 * that checks by default and never restarts anything. With `section` (actions or noFix) and `key`,
 * one group of the Remediation tab only. Generated from the asset's data by code, and recorded in
 * the audit log, like every export.
 */
export const GET = withApiErrorHandling("assets.remediation.plan", async (
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const { id } = await params
  const search = new URL(req.url).searchParams
  const format = search.get("format")
  if (format !== "md" && format !== "sh") {
    return NextResponse.json({ error: 'format must be "md" or "sh"' }, { status: 400 })
  }
  const section = search.get("section")
  const key = search.get("key")
  if ((section === null) !== (key === null) || (section !== null && section !== "actions" && section !== "noFix")) {
    return NextResponse.json({ error: 'section ("actions" or "noFix") and key go together' }, { status: 400 })
  }
  const only = section !== null && key !== null ? { section: section as "actions" | "noFix", key } : undefined

  const doc = await loadPlanDocument(id, only)
  if (!doc) return NextResponse.json({ error: "Asset not found" }, { status: 404 })
  if (only && doc.items.length === 0) {
    return NextResponse.json({ error: "This group has no open alerts any more: reload the page" }, { status: 404 })
  }
  if (format === "sh" && doc.asset.assetType === "docker_image") {
    return NextResponse.json({ error: "An image is updated by building it again, not by a script on it: download the Markdown plan" }, { status: 400 })
  }
  if (format === "sh" && scriptableItems(doc).length === 0) {
    // An appliance or a product is updated by its vendor's means (firmware, an installer), and a
    // dependency in the project that builds the asset: none of that is a script on the host.
    return NextResponse.json({ error: "No OS package update to script on this asset: download the Markdown plan" }, { status: 400 })
  }

  const text = format === "md" ? renderPlanMarkdown(doc) : renderPlanScript(doc)
  const steps = format === "md" ? doc.items.length : scriptableItems(doc).length
  await createAuditLog({
    userId: session.user.id,
    userEmail: session.user.email,
    action: "remediation_plan_exported",
    target: doc.asset.name || doc.asset.hostname,
    detail: `${format}: ${steps} step(s), ${doc.alertCount} finding(s)${only ? `; one group (${only.section})` : ""}`,
  })

  const name = `remediation-${fileSafe(doc.asset.hostname)}-${doc.generatedAt.toISOString().slice(0, 10)}.${format}`
  return new NextResponse(text, {
    headers: {
      "Content-Type": format === "md" ? "text/markdown; charset=utf-8" : "text/x-shellscript; charset=utf-8",
      "Content-Disposition": `attachment; filename="${name}"`,
      "Cache-Control": "no-store",
    },
  })
})

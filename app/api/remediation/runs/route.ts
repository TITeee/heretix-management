import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { authenticate } from "@/lib/api-auth"
import { auditIdentity } from "@/lib/api-token"
import { withApiErrorHandling } from "@/lib/api-handler"
import { readJsonBody } from "@/lib/request-body"
import { notifySlackRun } from "@/lib/slack"
import { notesFromReport } from "@/lib/update-notes"
import { parseRunReport, runDetail, runSummary, RUN_REPORT_MAX_BYTES } from "@/lib/remediation-run"

/**
 * Runs of one asset announced on Slack within an hour. A host runs once a night; more is a person
 * at work on it, or a stolen token that would flood the channel. The audit log has every run.
 */
const MAX_NOTICES_PER_HOUR = 5

/**
 * heretix-cli remediate reports here how a run on a host went (lib/remediation-run.ts). Why updates
 * were left out is kept for the Remediation tab (lib/update-notes.ts), of the last run only. A run
 * that applied nothing leaves it at that; one that did is recorded
 * as one audit log line, `remediation_applied`, announced on Slack, and kept as the last run on the asset page;
 * no package or alert changes: the new versions arrive with the upload the cli makes after an apply. Needs a token with the `remediate` scope (or a session).
 */
export const POST = withApiErrorHandling("remediation.runs", async (req: NextRequest) => {
  const authResult = await authenticate(req, ["remediate"])
  if ("response" in authResult) return authResult.response

  const parsed = parseRunReport(await readJsonBody(req, RUN_REPORT_MAX_BYTES))
  if ("error" in parsed) return NextResponse.json({ error: parsed.error }, { status: 400 })
  const { report } = parsed

  const asset = await prisma.asset.findUnique({
    where: { hostname: report.hostname },
    select: { id: true, name: true, hostname: true, assetType: true, updateNotes: true, assetTags: { select: { tagId: true } } },
  })
  if (!asset) return NextResponse.json({ error: "Asset not found" }, { status: 404 })
  if (asset.assetType === "docker_image") {
    return NextResponse.json({ error: "An image is updated by building it again, not by a command on it" }, { status: 400 })
  }

  const notes = notesFromReport(report, asset.updateNotes, new Date())
  if (notes) await prisma.asset.updateMany({ where: { id: asset.id }, data: { updateNotes: notes } })
  if (report.checkOnly) return NextResponse.json({ recorded: true }, { status: 201 })

  // Written directly, not through createAuditLog: that one swallows a failed write so the action it
  // records goes on, but here the record is the whole point. A failure is a 500 (withApiErrorHandling),
  // so the cli says it could not record the run instead of thinking it did.
  const target = asset.name || asset.hostname
  await prisma.auditLog.create({
    data: {
      ...auditIdentity(authResult.actor),
      action: "remediation_applied",
      target,
      detail: runDetail(report),
    },
  })
  // A run that tried nothing leaves the last one that did.
  const last = runSummary(report)
  if (last) {
    await prisma.asset.updateMany({
      where: { id: asset.id },
      data: { remediatedAt: new Date(), remediationSummary: last.summary, remediationFailed: last.failed },
    })
  }
  const recent = await prisma.auditLog.count({
    where: { action: "remediation_applied", target, createdAt: { gte: new Date(Date.now() - 60 * 60 * 1000) } },
  })
  // Not waited for: the host has nothing to do with whether Slack takes the message.
  if (recent <= MAX_NOTICES_PER_HOUR) void notifySlackRun({ name: target, tagIds: asset.assetTags.map((t) => t.tagId) }, report)
  return NextResponse.json({ recorded: true }, { status: 201 })
})

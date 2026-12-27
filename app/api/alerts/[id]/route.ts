import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { isIgnoreReason, isVexJustification, IGNORE_REASONS, REASON_REQUIRES_JUSTIFICATION, VEX_JUSTIFICATION_LABELS } from "@/lib/vex"
import { ALERT_STATUSES, isAlertStatus } from "@/lib/alerts/status"
import { withApiErrorHandling } from "@/lib/api-handler"
import { readJsonBody } from "@/lib/request-body"
import { syncDueDates } from "@/lib/sla-dates"

export const GET = withApiErrorHandling("alerts.get", async (
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const { id } = await params
  const alert = await prisma.alert.findUnique({ where: { id } })
  if (!alert) return NextResponse.json({ error: "Alert not found" }, { status: 404 })
  return NextResponse.json(alert)
})

export const PATCH = withApiErrorHandling("alerts.update", async (
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const { id } = await params
  const body = await readJsonBody(req)
  const { status, notes, vexJustification, ignoreReason } = body
  if (status !== undefined && !isAlertStatus(status)) {
    return NextResponse.json({ error: `status must be one of ${ALERT_STATUSES.join(", ")}` }, { status: 400 })
  }
  // Empty clears either field.
  if (ignoreReason && !isIgnoreReason(ignoreReason)) {
    return NextResponse.json({ error: `ignoreReason must be one of ${Object.keys(IGNORE_REASONS).join(", ")}` }, { status: 400 })
  }
  if (vexJustification && !isVexJustification(vexJustification)) {
    return NextResponse.json({ error: `vexJustification must be one of ${Object.keys(VEX_JUSTIFICATION_LABELS).join(", ")}` }, { status: 400 })
  }
  // Why the alert is set aside, recorded on the event of the change as the Remediation tab's
  // bulk accept records its memo, so the timeline and the reports show it.
  const comment = typeof body?.comment === "string" ? body.comment.trim() : ""

  const current = await prisma.alert.findUnique({
    where: { id },
    select: { status: true, ignoreReason: true, vexJustification: true, notes: true },
  })

  const update: {
    status?: string
    notes?: string
    resolvedAt?: Date | null
    vexJustification?: string | null
    ignoreReason?: string | null
    reopenOnFix?: boolean
    notApplicableByScan?: boolean
  } = {}

  // Ignoring an alert is a judgment that has to say what kind of judgment it is,
  // otherwise it silently drops out of the VEX export with no way to find it again.
  if (status === "ignored") {
    const effectiveReason = ignoreReason !== undefined ? ignoreReason : current?.ignoreReason
    const effectiveJustification =
      vexJustification !== undefined ? vexJustification : current?.vexJustification

    if (!isIgnoreReason(effectiveReason)) {
      return NextResponse.json({ error: "ignoreReason is required when status is ignored" }, { status: 400 })
    }
    if (effectiveReason === REASON_REQUIRES_JUSTIFICATION && !effectiveJustification) {
      return NextResponse.json(
        { error: "vexJustification is required when ignoreReason is not_affected" },
        { status: 400 }
      )
    }
  }

  // Both fields describe an ignore decision, so neither survives leaving that state.
  const leavingIgnored = status !== undefined && status !== "ignored"

  if (status) {
    update.status = status
    update.resolvedAt = status === "resolved" ? new Date() : null
  }
  if (notes !== undefined) update.notes = notes

  // "Reopen once a fix exists" belongs to the no-fix acceptance it was set
  // with, and "reopen once the role is installed" to the scan's own
  // not-affected call; a person changing the status or the reason has made a
  // new decision, which the scan leaves alone.
  if (leavingIgnored || (ignoreReason !== undefined && (ignoreReason || null) !== current?.ignoreReason)) {
    update.reopenOnFix = false
    update.notApplicableByScan = false
  }

  if (leavingIgnored) {
    update.ignoreReason = null
    update.vexJustification = null
  } else {
    if (ignoreReason !== undefined) update.ignoreReason = ignoreReason || null
    if (vexJustification !== undefined) update.vexJustification = vexJustification || null
    // A justification only means anything under not_affected.
    if (update.ignoreReason && update.ignoreReason !== REASON_REQUIRES_JUSTIFICATION) {
      update.vexJustification = null
    }
  }

  let alert = await prisma.alert.update({ where: { id }, data: update })
  // Its due date was not kept up to date while it was closed.
  const isActive = (s: string | undefined) => s === "open" || s === "in_progress"
  if (isActive(status) && !isActive(current?.status) && await syncDueDates({ alertIds: [id] }) > 0) {
    alert = await prisma.alert.findUniqueOrThrow({ where: { id } })
  }

  const userName = session.user?.name ?? session.user?.email ?? "Unknown"

  // Record a status_changed event
  if (status && current && current.status !== status) {
    await prisma.alertEvent.create({
      data: {
        alertId: id,
        type: "status_changed",
        data: {
          from: current.status,
          to: status,
          ...(alert.ignoreReason ? { ignoreReason: alert.ignoreReason } : {}),
          ...(comment && status === "ignored" ? { reason: comment } : {}),
          userName,
        },
      },
    })
  } else if (
    status === "ignored" &&
    current?.status === "ignored" &&
    current.ignoreReason !== alert.ignoreReason
  ) {
    // The status transition already covers a reason set on first ignoring an
    // alert; this covers changing the reason afterward (e.g. Not affected ->
    // Accepted risk) while status stays "ignored", which the branch above misses.
    await prisma.alertEvent.create({
      data: {
        alertId: id,
        type: "ignore_reason_changed",
        data: {
          from: current.ignoreReason ? IGNORE_REASONS[current.ignoreReason as keyof typeof IGNORE_REASONS] ?? current.ignoreReason : null,
          to: alert.ignoreReason ? IGNORE_REASONS[alert.ignoreReason as keyof typeof IGNORE_REASONS] ?? alert.ignoreReason : null,
          ...(comment ? { reason: comment } : {}),
          userName,
        },
      },
    })
  }

  // Record a vex_justification_set event
  if (vexJustification !== undefined && vexJustification && vexJustification !== current?.vexJustification) {
    await prisma.alertEvent.create({
      data: {
        alertId: id,
        type: "vex_justification_set",
        data: {
          justification: vexJustification,
          userName,
        },
      },
    })
  }

  // Record a notes_saved event, only when the text actually changed: saving again without an
  // edit (or a status change that sends the unchanged notes along) is not a timeline entry.
  if (
    notes !== undefined &&
    notes.trim().length > 0 &&
    notes.trim() !== (current?.notes ?? "").trim()
  ) {
    await prisma.alertEvent.create({
      data: {
        alertId: id,
        type: "notes_saved",
        data: {
          notes: notes.trim(),
          userName,
        },
      },
    })
  }

  return NextResponse.json(alert)
})

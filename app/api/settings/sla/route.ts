import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { DEFAULT_SLA_CONFIG, SLA_MODES, type SlaConfig } from "@/lib/sla"
import { loadSlaConfig, recalculateDueDates } from "@/lib/sla-dates"
import { withApiErrorHandling } from "@/lib/api-handler"
import { createAuditLog } from "@/lib/audit"
import { readJsonBody } from "@/lib/request-body"

const NUMBER_FIELDS = ["slaCriticalHours", "slaHighHours", "slaMediumDays", "slaLowDays", "kevSlaHours", "onTimeTargetPercent"] as const

export const GET = withApiErrorHandling("settings.sla.get", async (req: NextRequest) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  return NextResponse.json(await loadSlaConfig())
})

export const POST = withApiErrorHandling("settings.sla.update", async (req: NextRequest) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  if (session.user?.role !== "admin") return NextResponse.json({ error: "Forbidden" }, { status: 403 })

  const config = (await readJsonBody(req)) as Partial<SlaConfig>

  // A value that is not a number would be saved as null, and a KEV period of null is a due date
  // that has already passed: refuse it, and save nothing. (Out of range is corrected below.)
  for (const key of NUMBER_FIELDS) {
    const v = config[key]
    if (v !== undefined && (typeof v !== "number" || !Number.isFinite(v))) {
      return NextResponse.json({ error: `${key} must be a number` }, { status: 400 })
    }
  }
  if (config.slaEnabled !== undefined && typeof config.slaEnabled !== "boolean") {
    return NextResponse.json({ error: "slaEnabled must be true or false" }, { status: 400 })
  }

  if (config.mode !== undefined && !SLA_MODES.includes(config.mode)) {
    return NextResponse.json({ error: `mode must be one of ${SLA_MODES.join(", ")}` }, { status: 400 })
  }

  const before = await loadSlaConfig()
  // Validate config
  const validated: SlaConfig = {
    slaEnabled: config.slaEnabled ?? DEFAULT_SLA_CONFIG.slaEnabled,
    // Kept when left out: a caller that does not know of modes must not switch it.
    mode: config.mode ?? before.mode,
    slaCriticalHours: Math.max(1, config.slaCriticalHours ?? DEFAULT_SLA_CONFIG.slaCriticalHours),
    slaHighHours: Math.max(1, config.slaHighHours ?? DEFAULT_SLA_CONFIG.slaHighHours),
    slaMediumDays: Math.max(1, config.slaMediumDays ?? DEFAULT_SLA_CONFIG.slaMediumDays),
    slaLowDays: Math.max(1, config.slaLowDays ?? DEFAULT_SLA_CONFIG.slaLowDays),
    kevSlaHours: Math.max(1, config.kevSlaHours ?? DEFAULT_SLA_CONFIG.kevSlaHours),
    onTimeTargetPercent: Math.min(100, Math.max(1, config.onTimeTargetPercent ?? DEFAULT_SLA_CONFIG.onTimeTargetPercent)),
  }

  await prisma.setting.upsert({
    where: { key: "sla_config" },
    update: { value: JSON.stringify(validated) },
    create: { key: "sla_config", value: JSON.stringify(validated) },
  })

  const changed = (Object.keys(validated) as (keyof SlaConfig)[]).filter((k) => validated[k] !== before[k])
  await createAuditLog({
    userId: session.user.id, userEmail: session.user.email,
    action: "sla_updated",
    detail: changed.length > 0 ? changed.map((k) => `${k}: ${before[k]} -> ${validated[k]}`).join(", ") : "no change",
  })

  // The two modes date alerts by different rules, so none may keep the other's.
  if (validated.mode !== before.mode) {
    const updated = await recalculateDueDates()
    await createAuditLog({
      userId: session.user.id, userEmail: session.user.email,
      action: "sla_recalculated", detail: `alerts: ${updated}`,
    })
  }

  return NextResponse.json(validated)
})

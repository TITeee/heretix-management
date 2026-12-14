import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { DEFAULT_SLA_CONFIG, type SlaConfig } from "@/lib/sla"
import { withApiErrorHandling } from "@/lib/api-handler"
import { createAuditLog } from "@/lib/audit"
import { readJsonBody } from "@/lib/request-body"

const NUMBER_FIELDS = ["slaCriticalHours", "slaHighHours", "slaMediumDays", "slaLowDays", "kevSlaHours", "onTimeTargetPercent"] as const

/** The saved setting over the defaults, as the Alerts due dates read it. */
async function currentConfig(): Promise<SlaConfig> {
  const setting = await prisma.setting.findUnique({ where: { key: "sla_config" } })
  if (!setting) return DEFAULT_SLA_CONFIG
  try {
    return { ...DEFAULT_SLA_CONFIG, ...(JSON.parse(setting.value) as Partial<SlaConfig>) }
  } catch {
    return DEFAULT_SLA_CONFIG
  }
}

export const GET = withApiErrorHandling("settings.sla.get", async (req: NextRequest) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const setting = await prisma.setting.findUnique({
    where: { key: "sla_config" },
  })

  if (!setting) {
    return NextResponse.json(DEFAULT_SLA_CONFIG)
  }

  try {
    const config = JSON.parse(setting.value) as Partial<SlaConfig>
    return NextResponse.json({ ...DEFAULT_SLA_CONFIG, ...config })
  } catch {
    // If parsing fails, return defaults
    return NextResponse.json(DEFAULT_SLA_CONFIG)
  }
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

  const before = await currentConfig()
  // Validate config
  const validated = {
    slaEnabled: config.slaEnabled ?? DEFAULT_SLA_CONFIG.slaEnabled,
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

  return NextResponse.json(validated)
})

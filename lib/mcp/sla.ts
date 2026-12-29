/**
 * An alert's SLA as the MCP tools give it: the status and due date the console shows, which mode
 * they follow, and the facts behind them. Nothing is calculated here that the console does not.
 */
import { BOD_ASSUMED, BOD_TIMELINES, isBodTimeline } from "@/lib/bod-26-04"
import { getAlertSeverityTier } from "@/lib/severity"
import { alertSlaStatus, type SlaConfig, type SlaStatus } from "@/lib/sla"

export type SlaAlert = {
  dueDate: Date | null
  bodTimeline?: string | null
  severity: string | null
  cvssScore: number | null
  isKev: boolean
  detectedAt: Date
  kevNoticedAt?: Date | null
  kevDateAdded?: Date | null
  ssvcAutomatable?: string | null
  ssvcTechnicalImpact?: string | null
}

export type McpSlaStatus = SlaStatus | "disabled" | "closed"

/** What each status means, for a reader that has only the word. A missing due date is never "no hurry" by itself. */
export const SLA_STATUS_MEANING: Record<McpSlaStatus, string> = {
  overdue: "past its due date",
  urgent: "due within 24 hours",
  warning: "due within 7 days",
  ok: "due in 7 days or more",
  unscored: "no due date because the vulnerability is not rated yet; this does not mean it can wait",
  next_upgrade: "no due date: BOD 26-04 has it fixed at the next upgrade",
  disabled: "SLA tracking is turned off in Settings",
  closed: "the alert is resolved or ignored, so no due date applies",
}

const CLOSED = ["resolved", "ignored"]

/** The status and due date, for a list. */
export function slaBrief(alert: Pick<SlaAlert, "dueDate" | "bodTimeline"> & { status: string }, config: SlaConfig, now: Date): { status: McpSlaStatus; dueDate: string | null } {
  if (!config.slaEnabled) return { status: "disabled", dueDate: null }
  if (CLOSED.includes(alert.status)) return { status: "closed", dueDate: null }
  return { status: alertSlaStatus(alert, now), dueDate: alert.dueDate?.toISOString() ?? null }
}

/** The same with its meaning, the mode and what the date rests on, for one alert. */
export function slaDetail(alert: SlaAlert & { status: string }, internetFacing: boolean, config: SlaConfig, now: Date) {
  const brief = slaBrief(alert, config, now)
  const out = { ...brief, meaning: SLA_STATUS_MEANING[brief.status] }
  if (brief.status === "disabled" || brief.status === "closed") return out
  if (config.mode === "bod_26_04") {
    return {
      ...out,
      mode: "bod_26_04" as const,
      basis: {
        timeline: isBodTimeline(alert.bodTimeline) ? BOD_TIMELINES[alert.bodTimeline].label : null,
        internetFacing,
        kev: alert.isKev,
        kevDateAdded: alert.kevDateAdded?.toISOString().slice(0, 10) ?? null,
        automatable: alert.ssvcAutomatable ?? BOD_ASSUMED.ssvcAutomatable,
        technicalImpact: alert.ssvcTechnicalImpact ?? BOD_ASSUMED.ssvcTechnicalImpact,
        /** CISA has not assessed the CVE, so the directive's stand-in values are used. */
        assumed: alert.ssvcAutomatable == null || alert.ssvcTechnicalImpact == null,
        detectedAt: alert.detectedAt.toISOString(),
      },
    }
  }
  return {
    ...out,
    mode: "severity" as const,
    basis: {
      severity: getAlertSeverityTier(alert.severity, alert.cvssScore),
      kev: alert.isKev,
      kevNoticedAt: alert.kevNoticedAt?.toISOString() ?? null,
      detectedAt: alert.detectedAt.toISOString(),
    },
  }
}

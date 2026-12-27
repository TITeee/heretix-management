/** Every status an alert can have. Anything else would drop it out of the lists and counts, which filter on these. */
export const ALERT_STATUSES = ["open", "in_progress", "resolved", "ignored"] as const

export type AlertStatus = (typeof ALERT_STATUSES)[number]

export function isAlertStatus(value: unknown): value is AlertStatus {
  return (ALERT_STATUSES as readonly unknown[]).includes(value)
}

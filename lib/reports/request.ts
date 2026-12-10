import { formatDay, parseSince, presetPeriod, type PeriodPreset, type ReportPeriod } from "./period"
import type { CountUnit } from "@/lib/count-unit"

/**
 * The executive report's conditions as URL parameters, read the same way by the page and the
 * API route, so a report's URL and its CSV always cover the same thing:
 *
 *   period  last_30_days (the default), last_90_days or since; every period ends now
 *   since   since only: the first day, YYYY-MM-DD
 *   tags    asset tag IDs, comma-separated: the report covers the assets carrying any of them;
 *           left out or empty, every asset
 *   unit    binary (the default) or source: count every alert, or one finding per source
 *           package, version and vulnerability (lib/count-unit.ts)
 */

export type PeriodChoice = PeriodPreset | "since"

export type ReportRequest = {
  choice: PeriodChoice
  period: ReportPeriod
  /** Empty: every asset. */
  tagIds: string[]
  unit: CountUnit
}

const PRESETS: PeriodPreset[] = ["last_30_days", "last_90_days"]

type Params = { get(name: string): string | null }

export function parseReportRequest(params: Params, now: Date = new Date()): ReportRequest | { error: string } {
  const choice = params.get("period") ?? "last_30_days"
  let period: ReportPeriod
  if (choice === "since") {
    const parsed = parseSince(params.get("since") ?? "", now)
    if ("error" in parsed) return parsed
    period = parsed
  } else if ((PRESETS as string[]).includes(choice)) {
    period = presetPeriod(choice as PeriodPreset, now)
  } else {
    return { error: `Unknown period: ${choice}` }
  }
  const tagIds = (params.get("tags") ?? "").split(",").filter((id) => id !== "")
  const unitParam = params.get("unit") ?? "binary"
  if (unitParam !== "binary" && unitParam !== "source") return { error: `Unknown unit: ${unitParam}` }
  return { choice: choice as PeriodChoice, period, tagIds, unit: unitParam }
}

/** The URL parameters of a request, as parseReportRequest reads them back. */
export function reportSearchParams(request: ReportRequest): URLSearchParams {
  const params = new URLSearchParams({ period: request.choice })
  if (request.choice === "since") params.set("since", formatDay(request.period.from))
  if (request.tagIds.length > 0) params.set("tags", request.tagIds.join(","))
  if (request.unit === "source") params.set("unit", "source")
  return params
}

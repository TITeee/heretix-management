import { Badge } from "@/components/ui/badge"
import { SCHEDULE_LABELS, SCHEDULE_NOTES, type ScheduleState } from "@/lib/host-schedule"

const GREEN = "border-green-300 text-green-800 dark:border-green-800 dark:text-green-300"

/** Whether a host reports by itself every night; nothing for an asset that cannot. */
export function ScheduleBadge({ state, lastReport }: { state: ScheduleState; lastReport: Date | null }) {
  if (state === "none") return null
  const title = SCHEDULE_NOTES[state] + (lastReport ? `\nLast report: ${new Date(lastReport).toLocaleString("en-US")}` : "")
  const color = state === "stopped" ? "" : state === "off" ? "text-muted-foreground" : GREEN
  return (
    <Badge variant={state === "stopped" ? "destructive" : "outline"} className={`font-normal ${color}`} title={title}>
      {SCHEDULE_LABELS[state]}
    </Badge>
  )
}

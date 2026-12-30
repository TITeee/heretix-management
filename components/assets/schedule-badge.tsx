import { Badge } from "@/components/ui/badge"
import { SCHEDULE_LABELS, SCHEDULE_NOTES, type ScheduleState } from "@/lib/host-schedule"

const GREEN = "border-green-300 text-green-800 dark:border-green-800 dark:text-green-300"

/** Whether a host reports by itself every night; nothing for an asset that cannot. */
export function ScheduleBadge({ state, lastReport }: { state: ScheduleState; lastReport: Date | null }) {
  if (state === "none") return null
  const title = SCHEDULE_NOTES[state] + (lastReport ? `\nLast report: ${new Date(lastReport).toLocaleString("en-US")}` : "")
  if (state === "off") return <span className="text-xs text-muted-foreground" title={title}>{SCHEDULE_LABELS.off}</span>
  return (
    <Badge variant={state === "stopped" ? "destructive" : "outline"} className={state === "stopped" ? "font-normal" : `font-normal ${GREEN}`} title={title}>
      {SCHEDULE_LABELS[state]}
    </Badge>
  )
}

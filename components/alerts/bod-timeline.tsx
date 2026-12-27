import { Badge } from "@/components/ui/badge"
import { BOD_ASSUMED, BOD_TIMELINES, countsFromKev, isBodTimeline } from "@/lib/bod-26-04"

export type BodTimelineAlert = {
  bodTimeline?: string | null
  isKev?: boolean
  detectedAt?: string
  kevDateAdded?: string | null
  ssvcAutomatable?: string | null
  ssvcTechnicalImpact?: string | null
}

/** Why an alert has the BOD 26-04 timeline it has: the four facts of CISA's table, and which of them are assumed. */
export function BodTimelineDetail({ alert, exposed }: { alert: BodTimelineAlert; exposed: boolean | null }) {
  if (!isBodTimeline(alert.bodTimeline)) return null
  const fromKev = alert.detectedAt !== undefined
    && countsFromKev({ isKev: alert.isKev ?? false, kevDateAdded: alert.kevDateAdded ?? null, detectedAt: alert.detectedAt })
  const kevDay = alert.kevDateAdded?.slice(0, 10)
  const answer = (value: string | null | undefined, assumed: string) => (
    <>
      <span className="capitalize">{value ?? assumed}</span>
      {!value && <span className="text-muted-foreground"> (assumed per BOD 26-04, not assessed by CISA)</span>}
    </>
  )
  return (
    <div className="flex items-start gap-2">
      <span className="w-28 text-muted-foreground shrink-0">BOD 26-04</span>
      <div className="space-y-1">
        <Badge variant="outline" className={`text-xs ${alert.bodTimeline === "3d_forensic" ? "bg-red-50 text-red-700 border-red-200" : ""}`}>
          {BOD_TIMELINES[alert.bodTimeline].label}
        </Badge>
        <ul className="text-xs space-y-0.5">
          {exposed !== null && <li>Publicly exposed: {exposed ? "Yes" : "No"} <span className="text-muted-foreground">(Internet Facing tag)</span></li>}
          <li>
            In KEV: {alert.isKev ? `Yes${kevDay ? `, added ${kevDay}` : ""}` : "No"}
            {fromKev && <span className="text-muted-foreground"> (counted from this date)</span>}
          </li>
          <li>Automatable: {answer(alert.ssvcAutomatable, BOD_ASSUMED.ssvcAutomatable)}</li>
          <li>Technical impact: {answer(alert.ssvcTechnicalImpact, BOD_ASSUMED.ssvcTechnicalImpact)}</li>
        </ul>
      </div>
    </div>
  )
}

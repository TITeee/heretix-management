import { Badge } from "@/components/ui/badge"
import { nameList, RESTART_LABELS, RESTART_UNKNOWN_NOTES, waitingLabel, type RestartState } from "@/lib/host-restart"

const AMBER = "border-amber-300 text-amber-800 dark:border-amber-700 dark:text-amber-300"

/** What a host has to restart for its updates to take effect; nothing when there is none. */
export function RestartBadges({ state, asOf }: { state: RestartState | null; asOf: Date | null }) {
  if (!state) return null
  const when = asOf ? `\nAs of ${new Date(asOf).toLocaleString("en-US")}` : ""
  if (state.unknown) return <span className="text-xs text-muted-foreground" title={RESTART_UNKNOWN_NOTES[state.unknown] + when}>{RESTART_LABELS.unknown}</span>
  const waiting = waitingLabel(state)
  const names = [
    state.services.length > 0 ? `Services: ${nameList(state.services)}` : "",
    state.processes.length > 0 ? `Processes outside a service: ${nameList(state.processes)}` : "",
  ].filter(Boolean).join("\n")
  return (
    <span className="flex flex-wrap gap-1">
      {state.reboot && (
        <Badge variant="destructive" className="font-normal" title={`Runs kernel ${state.reboot.running}; ${state.reboot.installed} is installed and starts with a reboot.${when}`}>
          {RESTART_LABELS.reboot}
        </Badge>
      )}
      {waiting && (
        <Badge variant="outline" className={`font-normal ${AMBER}`} title={`Still running the old code of an updated package until restarted.${names ? `\n${names}` : ""}${when}`}>
          {waiting}
        </Badge>
      )}
    </span>
  )
}

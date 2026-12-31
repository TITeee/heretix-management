/**
 * Why an OS update of the Remediation tab is not on its host yet, as heretix-cli remediate last
 * reported it: the host's repositories do not offer the fix (a rebuild that has not come out, a
 * mirror behind), the update failed, or it did not reach the fix. Without it the tab says "upgrade
 * to 1.2.3" for days, and only the log on the host says why nothing happens.
 *
 * It is the host's own word, so it is only shown: no alert, count or due date depends on it. Only
 * the last report is kept; the audit log has the runs that applied something.
 */
import type { RemediationAction } from "@/lib/remediation"
import type { RunReport } from "@/lib/remediation-run"

export type UpdateNoteKind = "not-offered" | "failed" | "not-fixed"

export type UpdateNote = {
  sourcePackage: string
  kind: UpdateNoteKind
  /** The version the plan asked for then: once the plan asks for another, the note is out of date. */
  needs: string
  /** not-offered: the newest versions the repositories have, "" when none was given. */
  newest: string
  /** When a report first said this of the same package and version. */
  since: string
}

export type UpdateNotes = { at: string; notes: UpdateNote[] }

/** A host that has not reported for this long is not described by its last report. */
export const NOTES_EXPIRE_DAYS = 7

function isNotes(v: unknown): v is UpdateNotes {
  const n = v as UpdateNotes | null
  return !!n && typeof n === "object" && typeof n.at === "string" && Array.isArray(n.notes)
}

/** The notes of a report, null when it says nothing of the repositories (an older heretix-cli, or they did not answer). */
export function notesFromReport(r: RunReport, previous: unknown, now: Date): UpdateNotes | null {
  if (!r.repositoriesAsked) return null
  const before = isNotes(previous) ? previous.notes : []
  const notes = new Map<string, UpdateNote>()
  for (const s of r.steps) {
    const kind: UpdateNoteKind | null = s.notOffered ? "not-offered"
      : s.status === "failed" ? "failed"
      : s.status === "applied" && s.result === "not-fixed" ? "not-fixed"
      : null
    if (!kind || !s.needs || s.sourcePackage === "?") continue
    const same = before.find((n) => n.sourcePackage === s.sourcePackage && n.kind === kind && n.needs === s.needs)
    notes.set(s.sourcePackage, {
      sourcePackage: s.sourcePackage, kind, needs: s.needs, newest: s.newest, since: same?.since ?? now.toISOString(),
    })
  }
  return { at: now.toISOString(), notes: [...notes.values()] }
}

export type ShownNote = Pick<UpdateNote, "kind" | "newest" | "since"> & { at: string }

/** The note for a change of the plan, if the last report still describes it. */
export function noteFor(action: Pick<RemediationAction, "kind" | "target" | "upgradeTo">, stored: unknown, now: Date): ShownNote | null {
  if (action.kind !== "os_update" || !isNotes(stored)) return null
  if (now.getTime() - new Date(stored.at).getTime() > NOTES_EXPIRE_DAYS * 24 * 60 * 60 * 1000) return null
  const n = stored.notes.find((x) => x.sourcePackage === action.target)
  if (!n || !action.upgradeTo.some((u) => u.version === n.needs)) return null
  return { kind: n.kind, newest: n.newest, since: n.since, at: stored.at }
}

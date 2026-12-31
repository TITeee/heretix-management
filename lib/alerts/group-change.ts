/** An alert of a grouped row: one binary package of the source package the row stands for. */
export type GroupMember = { id: string; packageName: string; notes: string | null }

/** The alerts a decision made in the detail panel is about: the open one first, then the rest of its row. */
export function groupAlertIds(alertId: string, members: GroupMember[] | undefined): string[] {
  return [alertId, ...(members ?? []).map((m) => m.id).filter((id) => id !== alertId)]
}

/**
 * The alerts that notes written in the panel are saved to: the open one, and those of its row that
 * had the same notes (or, like it, none). The panel shows only the open alert's notes, so a
 * package with notes of its own keeps them rather than losing them unseen.
 */
export function notesAlertIds(alert: { id: string; notes: string | null }, members: GroupMember[] | undefined): string[] {
  const text = (n: string | null) => (n ?? "").trim()
  return groupAlertIds(alert.id, (members ?? []).filter((m) => text(m.notes) === text(alert.notes)))
}

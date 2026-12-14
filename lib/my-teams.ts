/**
 * The "My teams" view of the Alerts and Assets lists: the alerts or assets of the user's teams.
 * The assets with no team are left out (the user may change them too, but they are no one's
 * work); "Show every team" or the Team filter's "No team" brings them in. The sidebar opens both
 * lists on it for a user in a team; a plain /alerts or /assets, and every badge's link, still
 * lists everything.
 */

/** The team filter of the view: the user's teams, sorted. */
export function myTeamsFilter(teamIds: readonly string[]): string[] {
  return [...teamIds].sort()
}

/** Where the sidebar's link to a list ("/alerts", "/assets") goes. */
export function myTeamsHref(path: string, teamIds: readonly string[]): string {
  if (teamIds.length === 0) return path
  return `${path}?team=${myTeamsFilter(teamIds).map(encodeURIComponent).join(",")}`
}

/** The team filter a list's `team` URL parameter names (ids, and "none" for no team). */
export function teamParam(value: string | string[] | undefined): string[] {
  const raw = Array.isArray(value) ? value.join(",") : value ?? ""
  return raw.split(",").map((v) => v.trim()).filter(Boolean)
}

/** Whether the list's team filter is the "My teams" view, so the page can say what it hides. */
export function isMyTeamsFilter(selected: readonly string[], teamIds: readonly string[]): boolean {
  if (teamIds.length === 0) return false
  const want = new Set(myTeamsFilter(teamIds))
  return selected.length === want.size && selected.every((t) => want.has(t))
}

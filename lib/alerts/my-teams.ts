/**
 * The Alerts list's "My teams" view: the alerts of the user's teams and of the assets with no
 * team, which are the alerts the user may change. The sidebar opens the list on it for a user in a
 * team; a plain /alerts, and every badge's link, still lists everything.
 */
const NO_TEAM = "none"

/** The team filter of the view, in the list's own order (the user's teams sorted, then no team). */
export function myTeamsFilter(teamIds: readonly string[]): string[] {
  return [...[...teamIds].sort(), NO_TEAM]
}

/** Where the sidebar's Alerts link goes. */
export function alertsHref(teamIds: readonly string[]): string {
  if (teamIds.length === 0) return "/alerts"
  return `/alerts?team=${myTeamsFilter(teamIds).map(encodeURIComponent).join(",")}`
}

/** Whether the list's team filter is the "My teams" view, so the page can say what it hides. */
export function isMyTeamsFilter(selected: readonly string[], teamIds: readonly string[]): boolean {
  if (teamIds.length === 0) return false
  const want = new Set(myTeamsFilter(teamIds))
  return selected.length === want.size && selected.every((t) => want.has(t))
}

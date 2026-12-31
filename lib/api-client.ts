/** Said when the console is used after the session has ended; proxy.ts answers 401 then. */
const SIGNED_OUT = "Your session has ended. Sign in again, then retry."

/**
 * Sends a change to one of the console's own API routes and returns what went wrong, or null when
 * it was saved. It never throws, so a caller cannot take a change that failed for one that was made.
 */
export async function sendChange(url: string, method: "POST" | "PATCH" | "DELETE", body?: unknown): Promise<string | null> {
  let res: Response
  try {
    res = await fetch(url, {
      method,
      ...(body !== undefined && { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }),
    })
  } catch {
    return "The server could not be reached. Nothing was changed."
  }
  // A redirect leads to the login page, whose 200 says nothing about the change.
  if (res.status === 401 || res.redirected) return SIGNED_OUT
  if (res.ok) return null
  const data = await res.json().catch(() => null)
  return typeof data?.error === "string" && data.error ? data.error : `The change failed (HTTP ${res.status}).`
}

/** The same change to several alerts: the ids that were changed, and why the first of the others was not. */
export async function sendAlertChange(ids: string[], body: Record<string, unknown>): Promise<{ changed: string[]; error: string | null }> {
  const errors = await Promise.all(ids.map((id) => sendChange(`/api/alerts/${id}`, "PATCH", body)))
  return { changed: ids.filter((_, i) => errors[i] === null), error: errors.find((e) => e !== null) ?? null }
}

export function sendAlertStatus(ids: string[], status: string): Promise<{ changed: string[]; error: string | null }> {
  return sendAlertChange(ids, { status })
}

/** "3 of 50 alerts were not updated: ...", or the reason alone for a single alert. */
export function statusFailureText(total: number, changed: number, error: string, single = "Status not updated"): string {
  return total === 1 ? `${single}: ${error}` : `${total - changed} of ${total} alerts were not updated: ${error}`
}

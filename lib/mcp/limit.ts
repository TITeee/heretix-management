/**
 * How many tool calls one access token may make: an agent that loops would otherwise keep the
 * database busy for everyone on the console. Counted per call, not per request, since one request
 * can carry several. In memory, like the limits of lib/rate-limit.ts, with a bucket per token.
 */
export const MCP_CALLS_PER_MINUTE = 60
const WINDOW_MS = 60 * 1000

const windows = new Map<string, { count: number; resetAt: number }>()

/** Counts one call; returns the seconds to wait when the token has used up its minute, else null. */
export function claimMcpCall(tokenId: string, now = Date.now()): number | null {
  const current = windows.get(tokenId)
  if (!current || now >= current.resetAt) {
    for (const [key, w] of windows) if (now >= w.resetAt) windows.delete(key)
    windows.set(tokenId, { count: 1, resetAt: now + WINDOW_MS })
    return null
  }
  if (current.count >= MCP_CALLS_PER_MINUTE) return Math.max(1, Math.ceil((current.resetAt - now) / 1000))
  current.count++
  return null
}

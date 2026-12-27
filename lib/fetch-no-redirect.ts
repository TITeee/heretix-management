/** The server answered with a redirect, which is never followed. */
export class RedirectRefusedError extends Error {}

/**
 * fetch for an address set in Settings (heretix-api, the Slack webhook). A redirect is an error:
 * followed, it would send the request, its API key included, to a server nobody entered, and past
 * the check of the address (lib/url-guard.ts).
 */
export async function fetchNoRedirect(url: string, init: RequestInit = {}): Promise<Response> {
  const res = await fetch(url, { ...init, redirect: "manual" })
  const redirected = res.status >= 300 && res.status < 400
  if (!redirected) return res
  await res.body?.cancel()
  let target = "another address"
  try {
    // Without its path and query, which can hold anything.
    target = new URL(res.headers.get("location") ?? "", url).origin
  } catch { /* not readable as an address */ }
  throw new RedirectRefusedError(`The server answered with a redirect to ${target}, which is not followed: set the URL in Settings to its own address`)
}

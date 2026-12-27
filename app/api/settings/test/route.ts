import { NextRequest, NextResponse } from "next/server"
import { auth } from "@/lib/auth"
import { assertPublicHttpUrl } from "@/lib/url-guard"
import { withApiErrorHandling } from "@/lib/api-handler"
import { readJsonBody } from "@/lib/request-body"
import { fetchNoRedirect, RedirectRefusedError } from "@/lib/fetch-no-redirect"
import { isMaskedSecret } from "@/lib/settings-keys"
import { API_KEY_NEEDED, changesHeretixApiHost, secretOrStored } from "@/lib/settings-store"

export const POST = withApiErrorHandling("settings.test", async (req: NextRequest) => {
  const session = await auth()
  if (!session || session.user?.role !== "admin") {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const { url, apiKey: sentKey } = (await readJsonBody(req)) as { url?: unknown; apiKey?: unknown }
  if (!url || typeof url !== "string") return NextResponse.json({ error: "url is required" }, { status: 400 })
  const apiKey = await secretOrStored("HERETIX_API_KEY", sentKey)

  try {
    await assertPublicHttpUrl(url)
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Invalid URL"
    return NextResponse.json({ error: msg }, { status: 400 })
  }

  if (isMaskedSecret(sentKey) && await changesHeretixApiHost(url)) {
    return NextResponse.json({ error: API_KEY_NEEDED }, { status: 400 })
  }

  const headers: Record<string, string> = {}
  if (apiKey) headers["x-api-key"] = apiKey

  try {
    const res = await fetchNoRedirect(`${url}/api/v1/vulnerabilities/stats`, {
      headers,
      cache: "no-store",
      signal: AbortSignal.timeout(5_000),
    })
    if (!res.ok) {
      return NextResponse.json({ error: `API responded with ${res.status}` }, { status: 502 })
    }
    const data = await res.json()
    return NextResponse.json(data)
  } catch (err) {
    if (err instanceof RedirectRefusedError) return NextResponse.json({ error: err.message }, { status: 502 })
    return NextResponse.json({ error: "Could not connect to heretix-api" }, { status: 502 })
  }
})

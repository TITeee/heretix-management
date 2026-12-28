import { NextRequest, NextResponse } from "next/server"
import { auth } from "@/lib/auth"
import { assertPublicHttpUrl } from "@/lib/url-guard"
import { withApiErrorHandling } from "@/lib/api-handler"
import { readJsonBody } from "@/lib/request-body"
import { envHeretixApiUrl } from "@/lib/heretix-api"
import { fetchNoRedirect, RedirectRefusedError } from "@/lib/fetch-no-redirect"
import { isMaskedSecret } from "@/lib/settings-keys"
import { API_KEY_NEEDED, apiKeyToTest, savedKeyWouldMove } from "@/lib/settings-store"

export const POST = withApiErrorHandling("settings.test", async (req: NextRequest) => {
  const session = await auth()
  if (!session || session.user?.role !== "admin") {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const { url: sentUrl, apiKey: sentKey } = (await readJsonBody(req)) as { url?: unknown; apiKey?: unknown }
  if (typeof sentUrl !== "string") return NextResponse.json({ error: "url is required" }, { status: 400 })
  // Empty fields stand for the environment's values, as they do once saved.
  const url = sentUrl || envHeretixApiUrl()
  const apiKey = await apiKeyToTest(sentKey)

  try {
    await assertPublicHttpUrl(url)
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Invalid URL"
    return NextResponse.json({ error: msg }, { status: 400 })
  }

  const key = isMaskedSecret(sentKey) ? undefined : typeof sentKey === "string" ? sentKey : ""
  if (await savedKeyWouldMove({ url, key })) {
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

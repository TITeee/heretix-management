import { NextRequest, NextResponse } from "next/server"
import { createMcpHandler } from "@modelcontextprotocol/server"
import { authenticate } from "@/lib/api-auth"
import { withApiErrorHandling } from "@/lib/api-handler"
import { logger } from "@/lib/logger"
import { buildMcpServer, type TokenActor } from "@/lib/mcp/server"

/** A tool call is a few hundred bytes. */
const MAX_BODY_BYTES = 64 * 1024

// One server per request and nothing kept between them, for clients of the 2025 protocol versions
// and of 2026-07-28 alike. Nothing here ever changes under a client, so no stream to wait on it.
const handler = createMcpHandler(
  (ctx) => buildMcpServer(ctx.authInfo?.extra?.actor as TokenActor),
  {
    maxRequestBodySize: MAX_BODY_BYTES,
    maxSubscriptions: 0,
    onerror: (err) => logger.warn("mcp request rejected", { error: err.message }),
  },
)

/**
 * A page of another site cannot call this through a visitor's browser: it has no token to send, and
 * its Origin gives it away besides (the protocol asks servers to check it; the SDK does not).
 * Agents send none.
 */
function foreignOrigin(req: NextRequest): boolean {
  const origin = req.headers.get("origin")
  if (origin === null) return false
  try {
    return new URL(origin).host !== req.headers.get("host")
  } catch {
    return true // "null": a sandboxed page or a file
  }
}

/**
 * The read-only MCP server, for an AI agent of the user's choice: assets, alerts with their SLA,
 * packages and remediation plans (lib/mcp/). Needs a token with the `read` scope; a signed-in
 * session is not enough, so nothing in a browser can use it on a user's behalf.
 */
export const POST = withApiErrorHandling("mcp", async (req: NextRequest) => {
  if (foreignOrigin(req)) return NextResponse.json({ error: "Requests from other sites are refused" }, { status: 403 })
  if (!req.headers.get("authorization")?.toLowerCase().startsWith("bearer ")) {
    return NextResponse.json({ error: "An access token with the read scope is required (Settings, Access Tokens)" }, { status: 401 })
  }
  const authResult = await authenticate(req, ["read"])
  if ("response" in authResult) return authResult.response
  const { actor } = authResult
  if (actor.via !== "token") return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const res = await handler.fetch(req, {
    authInfo: { token: "", clientId: actor.tokenId, scopes: actor.scopes, extra: { actor } },
  })
  const headers = new Headers(res.headers)
  headers.set("Cache-Control", "no-store")
  return new NextResponse(res.body, { status: res.status, headers })
})

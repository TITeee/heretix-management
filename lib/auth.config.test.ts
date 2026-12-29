import { describe, it, expect } from "vitest"
import { NextRequest } from "next/server"
import { authConfig, isApiTokenRequest } from "./auth.config"

// proxy.ts gates every request on a session; this is the one exception it makes.
describe("isApiTokenRequest", () => {
  it("lets a bearer request through to the token routes only", () => {
    expect(isApiTokenRequest("/api/assets", "Bearer hx_abc")).toBe(true)
    expect(isApiTokenRequest("/api/assets/cm123/scan", "bearer hx_abc")).toBe(true)
    // heretix-cli remediate reads an asset's OS updates here (the remediate scope).
    expect(isApiTokenRequest("/api/remediation/plan", "Bearer hx_abc")).toBe(true)
    // ...and reports what it applied.
    expect(isApiTokenRequest("/api/remediation/runs", "Bearer hx_abc")).toBe(true)

    // An AI agent reads over MCP (the read scope).
    expect(isApiTokenRequest("/api/mcp", "Bearer hx_abc")).toBe(true)

    expect(isApiTokenRequest("/api/mcp/x", "Bearer hx_abc")).toBe(false)
    expect(isApiTokenRequest("/api/assets/cm123", "Bearer hx_abc")).toBe(false)
    expect(isApiTokenRequest("/api/alerts", "Bearer hx_abc")).toBe(false)
    expect(isApiTokenRequest("/api/settings/api-tokens", "Bearer hx_abc")).toBe(false)
    expect(isApiTokenRequest("/assets", "Bearer hx_abc")).toBe(false)
    expect(isApiTokenRequest("/api/remediation", "Bearer hx_abc")).toBe(false)
    expect(isApiTokenRequest("/api/remediation/plan/x", "Bearer hx_abc")).toBe(false)
    expect(isApiTokenRequest("/api/remediation/runs/r1", "Bearer hx_abc")).toBe(false)
    expect(isApiTokenRequest("/api/assets/cm123/remediation/plan", "Bearer hx_abc")).toBe(false)
  })

  it("requires a bearer Authorization header", () => {
    expect(isApiTokenRequest("/api/assets", null)).toBe(false)
    expect(isApiTokenRequest("/api/assets", "Basic dXNlcjpwYXNz")).toBe(false)
  })
})

describe("a request without a session", () => {
  const authorized = (path: string, headers: Record<string, string> = {}, auth: unknown = null) =>
    authConfig.callbacks!.authorized!({ auth, request: new NextRequest(`http://localhost${path}`, { headers }) } as never)

  it("gets a 401 from an API route, not the login page's 200", async () => {
    for (const headers of [{}, { "sec-fetch-mode": "cors" }] as Record<string, string>[]) {
      const res = (await authorized("/api/alerts/a1", headers)) as Response
      expect(res.status).toBe(401)
      expect((await res.json()).error).toContain("Sign in again")
    }
  })

  it("goes to the login page from a page, or from a clicked link to an export", () => {
    expect(authorized("/alerts")).toBe(false)
    expect(authorized("/api/alerts/export?format=json", { "sec-fetch-mode": "navigate" })).toBe(false)
  })

  it("passes with a session, a token for a token route, or on the way to sign in", () => {
    expect(authorized("/api/alerts/a1", {}, { user: { id: "u" } })).toBe(true)
    expect(authorized("/api/assets", { authorization: "Bearer hx_abc" })).toBe(true)
    expect(authorized("/login")).toBe(true)
    expect(authorized("/api/auth/session")).toBe(true)
  })
})

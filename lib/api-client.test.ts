import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import { sendAlertChange, sendAlertStatus, sendChange, statusFailureText } from "./api-client"

const fetchMock = vi.fn()
beforeEach(() => { fetchMock.mockReset(); vi.stubGlobal("fetch", fetchMock) })
afterEach(() => vi.unstubAllGlobals())

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })

describe("sendChange", () => {
  it("returns null when the change was saved, and sends the body as JSON", async () => {
    fetchMock.mockResolvedValue(json({}))
    expect(await sendChange("/api/x", "PATCH", { a: 1 })).toBeNull()
    expect(fetchMock).toHaveBeenCalledWith("/api/x", { method: "PATCH", headers: { "Content-Type": "application/json" }, body: '{"a":1}' })
  })

  it("sends no body when there is none", async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }))
    expect(await sendChange("/api/x", "DELETE")).toBeNull()
    expect(fetchMock).toHaveBeenCalledWith("/api/x", { method: "DELETE" })
  })

  it("returns the route's own reason", async () => {
    fetchMock.mockResolvedValue(json({ error: "Default tags cannot be deleted" }, 403))
    expect(await sendChange("/api/x", "DELETE")).toBe("Default tags cannot be deleted")
  })

  it("says something for an answer that is not JSON or has no reason", async () => {
    fetchMock.mockResolvedValueOnce(new Response("<html>", { status: 502 })).mockResolvedValueOnce(json({ error: 1 }, 500))
    expect(await sendChange("/api/x", "DELETE")).toContain("HTTP 502")
    expect(await sendChange("/api/x", "DELETE")).toContain("HTTP 500")
  })

  it("asks to sign in again on a 401, and when the login page answered with 200", async () => {
    const login = new Response("<html>", { status: 200 })
    Object.defineProperty(login, "redirected", { value: true })
    fetchMock.mockResolvedValueOnce(json({ error: "Unauthorized" }, 401)).mockResolvedValueOnce(login)
    expect(await sendChange("/api/x", "PATCH", {})).toContain("Sign in again")
    expect(await sendChange("/api/x", "PATCH", {})).toContain("Sign in again")
  })

  it("does not throw when the server cannot be reached", async () => {
    fetchMock.mockRejectedValue(new TypeError("fetch failed"))
    expect(await sendChange("/api/x", "DELETE")).toContain("could not be reached")
  })
})

describe("sendAlertStatus", () => {
  it("tells which alerts were changed when some were not", async () => {
    fetchMock.mockImplementation(async (url: string) => (url.endsWith("/b") ? json({ error: "Not found" }, 404) : json({})))
    expect(await sendAlertStatus(["a", "b", "c"], "resolved")).toEqual({ changed: ["a", "c"], error: "Not found" })
  })

  it("has no error when all were changed", async () => {
    fetchMock.mockImplementation(async () => json({}))
    expect(await sendAlertStatus(["a", "b"], "open")).toEqual({ changed: ["a", "b"], error: null })
  })
})

it("sendAlertChange sends the same decision to every alert", async () => {
  fetchMock.mockImplementation(async () => json({}))
  const body = { status: "ignored", ignoreReason: "accepted_risk", comment: "why" }
  expect(await sendAlertChange(["a", "b"], body)).toEqual({ changed: ["a", "b"], error: null })
  expect(fetchMock.mock.calls.map(([url, init]) => [url, JSON.parse(init.body)])).toEqual([["/api/alerts/a", body], ["/api/alerts/b", body]])
})

it("statusFailureText counts the alerts that were not updated", () => {
  expect(statusFailureText(50, 47, "Not found")).toBe("3 of 50 alerts were not updated: Not found")
  expect(statusFailureText(1, 0, "Not found")).toBe("Status not updated: Not found")
})

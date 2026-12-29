import { createServer, type Server } from "node:http"
import type { AddressInfo } from "node:net"
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest"

let apiUrl = ""
vi.mock("@/lib/db", () => ({
  prisma: { setting: { findUnique: vi.fn(async ({ where }: { where: { key: string } }) =>
    ({ value: where.key === "HERETIX_API_KEY" ? "secret-key" : apiUrl })) } },
}))

import { fetchNoRedirect, RedirectRefusedError } from "./fetch-no-redirect"
import { callAnthropic } from "./ai"
import { batchSearch, getStats } from "./heretix-api"
import { testSlackWebhook } from "./slack"

const listen = (server: Server) => new Promise<string>((resolve) =>
  server.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`)))

let otherUrl = ""
let reached = 0
const other = createServer((_, res) => { reached++; res.end("{}") })
const api = createServer((req, res) => {
  const status = Number(req.url?.match(/status=(\d+)/)?.[1] ?? 307)
  if (status === 200) return void res.end("{}")
  res.writeHead(status, { location: `${otherUrl}/login?token=1` }).end()
})

beforeAll(async () => { otherUrl = await listen(other); apiUrl = await listen(api) })
afterAll(() => { other.close(); api.close() })

describe("fetchNoRedirect", () => {
  it("answers as fetch does, and refuses every redirect, naming the server it leads to", async () => {
    expect((await fetchNoRedirect(`${apiUrl}/?status=200`)).status).toBe(200)
    for (const status of [301, 302, 307, 308]) {
      const err = await fetchNoRedirect(`${apiUrl}/?status=${status}`, { headers: { "x-api-key": "k" } }).catch((e) => e)
      expect(err).toBeInstanceOf(RedirectRefusedError)
      expect(err.message).toContain(`redirect to ${otherUrl},`)
    }
    expect(reached).toBe(0)
  })

  it("is what heretix-api and Slack are called with", async () => {
    await expect(batchSearch([{ package: "a", version: "1" }])).rejects.toThrow(RedirectRefusedError)
    await expect(getStats()).rejects.toThrow(RedirectRefusedError)
    await expect(testSlackWebhook(`${apiUrl}/hook`)).rejects.toThrow(RedirectRefusedError)
    expect(reached).toBe(0)
  })

  it("is what the AI provider is called with, whose address nobody can set", async () => {
    const realFetch = globalThis.fetch
    const sent = vi.spyOn(globalThis, "fetch").mockImplementation((_, init) => realFetch(`${apiUrl}/v1/messages`, init))
    const err = await callAnthropic({ apiKey: "k", model: "m", system: "s", messages: [] }).catch((e) => e)
    expect(sent.mock.calls.map(([url]) => url)).toEqual(["https://api.anthropic.com/v1/messages"])
    sent.mockRestore()
    expect(err).toBeInstanceOf(RedirectRefusedError)
    expect(err.message).toBe(`The server answered with a redirect to ${otherUrl}, which is not followed`)
    expect(reached).toBe(0)
  })
})

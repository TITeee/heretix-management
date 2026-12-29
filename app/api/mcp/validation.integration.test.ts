/** What the MCP route does with input that is wrong, hostile or at a limit. What the tools answer is in route.integration.test.ts. */
import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { generateApiToken, hashApiToken } from "@/lib/api-token"
import { logger } from "@/lib/logger"
import { MCP_CALLS_PER_MINUTE } from "@/lib/mcp/limit"
import * as route from "./route"

vi.mock("@/lib/auth", () => ({ auth: vi.fn().mockResolvedValue(null) }))
vi.mock("@/lib/heretix-api", async (original) => ({
  ...(await original<typeof import("@/lib/heretix-api")>()),
  getVulnerabilityById: vi.fn().mockResolvedValue(null),
}))

let bearer: string
async function newToken() {
  const t = generateApiToken()
  await prisma.apiToken.create({ data: { name: "agent", tokenHash: hashApiToken(t), prefix: t.slice(0, 8), scopes: ["read"], expiresAt: new Date(Date.now() + 1e9) } })
  return t
}

async function send(body: unknown, headers: Record<string, string | null> = {}) {
  const all = Object.entries({
    host: "localhost", "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${bearer}`, ...headers,
  }).filter((h): h is [string, string] => h[1] !== null)
  const res = await route.POST(new NextRequest("http://localhost/api/mcp", { method: "POST", headers: all, body: typeof body === "string" ? body : JSON.stringify(body) }))
  const text = await res.text()
  const messages = text.split("\n").filter((l) => l.startsWith("data: {")).map((l) => JSON.parse(l.slice(6)))
  return { status: res.status, messages: messages.length ? messages : text ? [JSON.parse(text)] : [] }
}
const toolCall = (name: unknown, args?: unknown, id = 1) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } })
async function call(name: string, args?: unknown): Promise<{ isError: boolean; text: string }> {
  const { status, messages: [m] } = await send(toolCall(name, args))
  expect(status).toBe(200)
  return { isError: m.result.isError === true, text: m.result.content[0].text }
}
const calls = () => prisma.auditLog.count({ where: { action: "mcp_tool_called" } })

beforeEach(async () => {
  await resetDb()
  bearer = await newToken()
  const asset = await prisma.asset.create({ data: { name: "Web", hostname: "web-01", osId: "u", osVersionId: "1", osName: "u" } })
  for (const n of ["100%", "1000", "a_b", "axb"]) {
    await prisma.package.create({ data: { assetId: asset.id, name: n, version: "1", rawVersion: "1", ecosystem: "npm", source: "npm", deps: [] } })
    await prisma.alert.create({ data: { assetId: asset.id, packageName: n, packageVersion: "1", ecosystem: "npm", externalId: `CVE-2026-${n}`, sources: ["osv"] } })
  }
})
afterAll(async () => {
  await prisma.$disconnect()
})

const REQUIRED: Record<string, object> = { list_assets: {}, search_alerts: {}, get_alert: { id: "x" }, search_packages: { name: "x" }, get_remediation_plan: { asset: "web-01" } }
/** Every text input, with the longest it may be. */
const TEXTS: [string, string, number][] = [
  ["list_assets", "search", 255], ["list_assets", "tag", 100],
  ["search_alerts", "asset", 255], ["search_alerts", "tag", 100], ["search_alerts", "cve", 100], ["search_alerts", "package", 255],
  ["get_alert", "id", 64], ["search_packages", "name", 200], ["search_packages", "asset", 255], ["get_remediation_plan", "asset", 255],
]
/** Every page size, with the largest it may be. */
const LIMITS: [string, number][] = [["list_assets", 100], ["search_alerts", 50], ["search_packages", 50], ["get_remediation_plan", 30]]

describe.each(TEXTS)("%s: %s", (tool, field, max) => {
  const withValue = (value: unknown) => call(tool, { ...REQUIRED[tool], [field]: value })

  it("is refused when it is not text, blank, too long, or has characters no name has", async () => {
    const wrong = [
      5, true, null, ["x"], { contains: "" }, { not: "" }, "", "   ", "\t\n", "x".repeat(max + 1),
      "a\u0000b", "a\nb", "\u001b[31mred", "a\u007fb", "a\u0085b", "\ud800", "a\udc00b",
    ]
    for (const value of wrong) {
      const { isError, text } = await withValue(value)
      expect(isError, JSON.stringify(value)).toBe(true)
      // By the check of the input, naming the field, and not by a query that failed.
      expect(text, JSON.stringify(value)).toMatch(new RegExp(`Input validation error.*${field}`))
    }
    expect(await calls()).toBe(0)
  })

  it("is taken at its longest, in any script, and with quotes and SQL in it, as plain text", async () => {
    const logged = vi.spyOn(logger, "error")
    for (const value of ["x".repeat(max), "日本語", "😀", "é", "' OR 1=1 --", "\"; DROP TABLE \"Alert\"; --", "\\", "$1", "${x}", "<script>"]) {
      const { text } = await withValue(value)
      expect(text, value).not.toMatch(/Input validation error|could not answer/)
    }
    expect(logged).not.toHaveBeenCalled()
    logged.mockRestore()
    expect(await prisma.alert.count()).toBe(4)
  })
})

describe.each(LIMITS)("%s: paging", (tool, max) => {
  it("takes whole numbers in range only", async () => {
    const args = (over: object) => ({ ...REQUIRED[tool], ...over })
    for (const limit of [0, -1, 1.5, max + 1, 1e300, "5", null, [5], true]) expect((await call(tool, args({ limit }))).text, `limit ${limit}`).toMatch(/Input validation error.*limit/)
    for (const page of [0, -1, 1.5, 10_001, "1", null, {}]) expect((await call(tool, args({ page }))).text, `page ${page}`).toMatch(/Input validation error.*page/)
    for (const over of [{ limit: 1 }, { limit: max }, { page: 1 }, { page: 10_000 }]) expect((await call(tool, args(over))).isError, JSON.stringify(over)).toBe(false)
  })

  it("gives an empty page past the end, with the total, rather than rows again", async () => {
    const past = JSON.parse((await call(tool, { ...REQUIRED[tool], ...(tool === "search_packages" ? { name: "1" } : {}), page: 9_999 })).text)
    expect(past).toMatchObject({ page: 9_999, returned: 0, hasMore: false })
    expect(past.total).toBeGreaterThan(0)
  })
})

describe("search_alerts: choices", () => {
  const VALID: Record<string, string[]> = {
    severity: ["critical", "high", "medium", "low", "na"],
    sla: ["overdue", "urgent", "warning", "ok", "next_upgrade", "unscored"],
    in_use: ["yes", "no", "unknown"],
    status: ["open", "in_progress", "resolved", "ignored"],
  }

  it.each(Object.entries(VALID))("%s takes each of its values and nothing else", async (field, values) => {
    for (const v of values) expect((await call("search_alerts", { [field]: [v] })).isError, v).toBe(false)
    expect((await call("search_alerts", { [field]: values })).isError).toBe(false)
    // An empty list would otherwise be read as no filter, and answer with every alert.
    for (const wrong of [[], values[0], [values[0].toUpperCase()], [values[0], "x"], [null], [...values, values[0]], {}, null]) {
      expect((await call("search_alerts", { [field]: wrong })).text, JSON.stringify(wrong)).toMatch(new RegExp(`Input validation error.*${field}`))
    }
  })

  it("takes the known values of fix, sort and kev", async () => {
    for (const ok of [{ fix: "available" }, { fix: "none" }, { kev: true }, ...["due_date", "cvss", "epss", "detected"].map((sort) => ({ sort }))]) {
      expect((await call("search_alerts", ok)).isError, JSON.stringify(ok)).toBe(false)
    }
    // `kev: false` is refused: "only those not in KEV" is not on offer, and it would look like it.
    for (const wrong of [{ fix: "yes" }, { fix: ["none"] }, { kev: false }, { kev: "true" }, { sort: "dueDate" }, { sort: "id; DROP TABLE x" }]) {
      expect((await call("search_alerts", wrong)).text, JSON.stringify(wrong)).toMatch(/Input validation error/)
    }
  })
})

describe("every tool", () => {
  it("refuses a field it does not have, and a missing one it needs", async () => {
    for (const [tool, args] of Object.entries(REQUIRED)) {
      for (const extra of [{ hostname: "web-01" }, { Limit: 5 }, { where: {} }]) expect((await call(tool, { ...args, ...extra })).text, tool).toMatch(/Input validation error.*Unrecognized key/)
      if (Object.keys(args).length) expect((await call(tool, {})).text, tool).toMatch(/Input validation error/)
      else expect((await call(tool)).isError, tool).toBe(false)
    }
  })

  it("does not take limits from a prototype", async () => {
    const { messages: [m] } = await send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_alerts","arguments":{"__proto__":{"limit":1}}}}`)
    expect(JSON.parse(m.result.content[0].text).returned).toBe(4)
    expect(({} as { limit?: number }).limit).toBeUndefined()
  })
})

describe("wildcards", () => {
  it("are searched for as the characters they are", async () => {
    const found = async (tool: string, args: object) => JSON.parse((await call(tool, args)).text)
    for (const [text, name] of [["100%", "100%"], ["%", "100%"], ["a_b", "a_b"], ["_", "a_b"]]) {
      expect((await found("search_packages", { name: text })).packages.map((p: { name: string }) => p.name), text).toEqual([name])
      expect((await found("search_alerts", { package: text })).alerts.map((a: { sourcePackage: string }) => a.sourcePackage), text).toEqual([name])
      expect((await found("search_alerts", { cve: text })).total, text).toBe(1)
    }
    // An asset or tag is named, not searched for: a wildcard matches none.
    for (const asset of ["web-0_", "%", "WEB-01"]) expect((await call("search_alerts", { asset })).text, asset).toMatch(/No asset/)
    await prisma.tag.create({ data: { name: "prod", type: "asset" } })
    for (const tag of ["%", "pro_"]) {
      expect((await call("search_alerts", { tag })).text, tag).toMatch(/There is no tag/)
      expect((await found("list_assets", { tag })).total, tag).toBe(0)
    }
  })
})

describe("the request", () => {
  it("is answered with an error of the protocol when it is not one", async () => {
    for (const body of ["", "{", "null", "[]", "\"x\"", "5", { jsonrpc: "2.0", id: 1 }, { jsonrpc: "1.0", id: 1, method: "tools/list" }]) expect((await send(body)).status, JSON.stringify(body)).toBe(400)
    for (const [name, args] of [["delete_asset", {}], ["constructor", {}], ["__proto__", {}], ["", {}], [5, {}], ["list_assets", [1]], ["list_assets", "x"]] as const) {
      expect((await send(toolCall(name, args))).messages[0].error, String(name)).toMatchObject({ code: -32602 })
    }
    for (const method of ["admin/x", "resources/list", "prompts/list"]) expect((await send({ jsonrpc: "2.0", id: 1, method })).messages[0].error.code, method).toBe(-32601)
    expect(await calls()).toBe(0)
  })

  it("needs JSON, an accepted answer type and a known protocol version", async () => {
    const body = toolCall("list_assets", {})
    expect((await send(body, { "content-type": "text/plain" })).status).toBe(415)
    expect((await send(body, { "content-type": null })).status).toBe(415)
    expect((await send(body, { accept: null })).status).toBe(406)
    expect((await send(body, { "mcp-protocol-version": "1999-01-01" })).status).toBe(400)
  })

  it("is refused over 64 KB, by what arrives and not only by what it declares", async () => {
    const body = (n: number) => JSON.stringify(toolCall("list_assets", { search: "" })).replace('""', `"${"x".repeat(n)}"`)
    const base = body(0).length
    expect((await send(body(64 * 1024 - base))).status).toBe(200) // read, then refused as too long a text
    expect((await send(body(64 * 1024 - base + 1))).status).toBe(413)
    const chunks = Array.from({ length: 70 }, () => new TextEncoder().encode(" ".repeat(1024)))
    const stream = new ReadableStream({ pull: (c) => { const next = chunks.shift(); if (next) c.enqueue(next); else c.close() } })
    const res = await route.POST(new NextRequest("http://localhost/api/mcp", {
      method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${bearer}` }, body: stream, duplex: "half",
    }))
    expect(res.status).toBe(413)
  })

  it("is not slowed or broken by deep nesting", async () => {
    const deep = "[".repeat(20_000) + "]".repeat(20_000)
    expect((await send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_assets","arguments":{"search":${deep}}}}`)).messages[0].result.isError).toBe(true)
  })

  it("counts each call of a batch against the token's limit", async () => {
    const batch = Array.from({ length: MCP_CALLS_PER_MINUTE + 5 }, (_, i) => toolCall("list_assets", { limit: 1 }, i + 1))
    const { messages } = await send(batch)
    expect(messages).toHaveLength(MCP_CALLS_PER_MINUTE + 5)
    expect(messages.filter((m) => m.result.isError)).toHaveLength(5)
    expect(await calls()).toBe(MCP_CALLS_PER_MINUTE)
  })

  it("cannot open a stream to wait on", async () => {
    const _meta = { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": { name: "c", version: "1" }, "io.modelcontextprotocol/clientCapabilities": {} }
    const { messages: [m] } = await send({ jsonrpc: "2.0", id: 1, method: "subscriptions/listen", params: { _meta, notifications: { toolsListChanged: true } } }, { "mcp-protocol-version": "2026-07-28", "mcp-method": "subscriptions/listen" })
    expect(m.error.message).toMatch(/limit reached/)
    expect(Object.keys(route)).toEqual(["POST"])
  })
})

describe("the token and origin", () => {
  it("are taken only in their exact form", async () => {
    const good = bearer
    const status = async (headers: Record<string, string | null>) => (await send(toolCall("list_assets", {}), headers)).status
    for (const authorization of [null, "", "Bearer", "Bearer ", `Basic ${good}`, good, `Bearer ${good} x`, `Bearer ${good}x`, `Bearer ${good.slice(0, -1)}`, `Bearer ${good.toUpperCase()}`, "Bearer hx_"]) {
      expect(await status({ authorization }), String(authorization?.slice(0, 12))).toBe(401)
    }
    expect(await status({ authorization: `bearer ${good}` })).toBe(200)
    for (const origin of ["", "null", "x", "https://localhost.evil.example", "http://localhost:8080", "http://evil.example/localhost", "file://"]) expect(await status({ origin }), origin).toBe(403)
  })
})

describe("the audit line", () => {
  it("keeps a long input short, on one line, and whole characters or not, is written", async () => {
    await call("search_alerts", { package: "😀".repeat(120), cve: "a" + "😀".repeat(49), tag: "x".repeat(99) })
    await call("search_packages", { name: "é\"\\" })
    const lines = await prisma.auditLog.findMany({ where: { action: "mcp_tool_called" } })
    expect(lines).toHaveLength(2)
    for (const { detail } of lines) {
      expect(detail!.length).toBeLessThan(360)
      expect(detail).not.toMatch(/\n/)
    }
  })
})

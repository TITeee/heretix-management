import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest } from "next/server"

const KEY = "hx-secret-key-123"
vi.mock("@/lib/db", () => ({ prisma: { setting: { findUnique: vi.fn().mockResolvedValue(null) } } }))
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))

import { auth } from "@/lib/auth"
import { GET as suggest } from "./route"
import { GET as catalog } from "@/app/api/catalog/route"

const answer = (status: number, body: unknown = {}) => vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status })))
const ask = async () => ({
  suggest: await (await suggest(new NextRequest("http://localhost/api/search/suggest?q=BR-62"))).text(),
  catalog: await (await catalog(new NextRequest("http://localhost/api/catalog"))).text(),
})

describe("name suggestions and the catalog when heretix-api does not give them", () => {
  beforeEach(() => {
    vi.mocked(auth).mockResolvedValue({ user: { id: "u1" } } as never)
    vi.stubEnv("HERETIX_API_KEY", KEY)
  })
  afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs() })

  it("say so for a refused key, a failure and no answer, without the error or the key", async () => {
    const cases = [() => answer(401, { error: `bad key ${KEY}` }), () => answer(403), () => answer(500), () => vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error(`connect ECONNREFUSED http://internal:5000 ${KEY}`)))]
    for (const set of cases) {
      set()
      const { suggest: s, catalog: c } = await ask()
      expect(JSON.parse(s)).toEqual({ suggestions: [], details: [], unavailable: true })
      expect(JSON.parse(c)).toEqual({ available: false, unavailable: true, entries: [] })
    }
  })

  it("do not for an older heretix-api, a refused request or the rate limit", async () => {
    for (const status of [400, 404, 429]) {
      answer(status)
      const { suggest: s, catalog: c } = await ask()
      expect(JSON.parse(s).unavailable).toBe(false)
      expect(JSON.parse(c)).toMatchObject({ available: false, unavailable: false })
    }
  })

  it("have no such mark when heretix-api answers, with names or with none", async () => {
    answer(200, { suggestions: [], details: [], entries: [] })
    const { suggest: s, catalog: c } = await ask()
    expect(JSON.parse(s)).toEqual({ suggestions: [], details: [] })
    expect(JSON.parse(c)).toEqual({ available: true, entries: [] })
  })
})

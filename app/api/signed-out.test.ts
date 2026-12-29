import { describe, it, expect, beforeEach, vi } from "vitest"
import { NextRequest } from "next/server"

// Calls every API route as nobody. proxy.ts stops such a request before it gets to a route, but
// not on every path: the token routes, and any path that ends like an image (/api/assets/x.png).
// So each route has to refuse it by itself, before it reads or sends anything.

const touched = vi.hoisted(() => [] as string[])

vi.mock("@/lib/auth", () => ({ auth: vi.fn().mockResolvedValue(null) }))
vi.mock("@/lib/db", () => ({
  prisma: new Proxy({}, {
    get(_, name) {
      touched.push(`prisma.${String(name)}`)
      throw new Error("the database was used")
    },
  }),
}))

type Handler = (req: NextRequest, ctx: { params: Promise<Record<string, string>> }) => Promise<Response>
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

// Signing in is what these are for.
const PUBLIC = ["./auth/[...nextauth]/route.ts"]
const routes = import.meta.glob<Record<string, unknown>>(["./**/route.ts"])

describe("a request that is not signed in", () => {
  beforeEach(() => {
    touched.length = 0
    vi.stubGlobal("fetch", vi.fn(async () => {
      touched.push("fetch")
      throw new Error("a request was sent")
    }))
  })

  it("finds the routes", () => {
    expect(Object.keys(routes).length).toBeGreaterThan(50)
    for (const file of PUBLIC) expect(Object.keys(routes)).toContain(file)
  })

  for (const [file, load] of Object.entries(routes)) {
    if (PUBLIC.includes(file)) continue
    it(`is refused by ${file.slice(1, -"/route.ts".length)}`, async () => {
      const route = await load()
      const methods = METHODS.filter((m) => m in route)
      expect(methods).not.toEqual([])
      for (const method of methods) {
        for (const headers of [{}, { authorization: "Bearer not-a-token" }] as Record<string, string>[]) {
          const req = new NextRequest(`http://localhost/api${file.slice(1, -"/route.ts".length)}`, {
            method, headers, ...(["GET", "HEAD"].includes(method) ? {} : { body: "{}" }),
          })
          const res = await (route[method] as Handler)(req, { params: Promise.resolve({ id: "x", pkgId: "x" }) })
          expect(res.status, method).toBe(401)
          expect(touched, method).toEqual([])
        }
      }
    })
  }
})

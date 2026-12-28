import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { NextResponse } from "next/server"
import { Prisma } from "@prisma/client"
import { withApiErrorHandling } from "./api-handler"

const logged = vi.spyOn(console, "error").mockImplementation(() => {})
beforeEach(() => logged.mockClear())
afterEach(() => vi.clearAllMocks())

const failing = (err: unknown) => withApiErrorHandling("things.get", async () => { throw err })()

describe("withApiErrorHandling", () => {
  it("logs an unexpected error with its stack, and answers without either", async () => {
    const err = new TypeError("x is undefined")
    const res = await failing(err)
    expect(res.status).toBe(500)
    expect(await res.json()).toEqual({ error: "Internal server error" })
    expect(JSON.parse(logged.mock.calls[0][0])).toMatchObject({
      level: "error", msg: "things.get failed", error: "x is undefined", stack: err.stack,
    })
  })

  it("logs something thrown that is not an Error", async () => {
    expect((await failing("nope")).status).toBe(500)
    expect(JSON.parse(logged.mock.calls[0][0])).toMatchObject({ level: "error", error: "nope" })
  })

  it("does not log what the request got wrong", async () => {
    const known = (code: string) => new Prisma.PrismaClientKnownRequestError("x", { code, clientVersion: "7" })
    expect((await failing(new SyntaxError("bad"))).status).toBe(400)
    expect((await failing(known("P2025"))).status).toBe(404)
    expect((await failing(known("P2002"))).status).toBe(409)
    expect(logged).not.toHaveBeenCalled()
  })

  it("passes the answer of the handler through", async () => {
    const res = await withApiErrorHandling("things.get", async () => NextResponse.json({ ok: true }))()
    expect(await res.json()).toEqual({ ok: true })
  })
})

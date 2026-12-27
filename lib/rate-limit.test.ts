import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"

const MIN = 60 * 1000
const T0 = new Date("2026-11-23T12:00:00Z").getTime()

// Each test gets a limiter of its own: the buckets are module state.
async function fresh() {
  vi.resetModules()
  return import("./rate-limit")
}

/** Whether an attempt would be refused, without leaving one counted. */
function limited(rl: Awaited<ReturnType<typeof fresh>>, email: string, ip: string): boolean {
  const attempt = rl.claimLoginAttempt(email, ip)
  attempt?.cancel()
  return attempt === null
}

beforeEach(() => {
  vi.useFakeTimers()
  vi.setSystemTime(T0)
})
afterEach(() => {
  vi.useRealTimers()
})

describe("the login limits", () => {
  it("stops an email after 5 failures and an address after 20, until the window is over", async () => {
    const rl = await fresh()
    for (let i = 0; i < 4; i++) rl.claimLoginAttempt("a@example.com", `192.0.2.${i}`)
    expect(limited(rl, "a@example.com", "198.51.100.1")).toBe(false)
    rl.claimLoginAttempt("a@example.com", "192.0.2.9")
    expect(limited(rl, "a@example.com", "198.51.100.1")).toBe(true)
    expect(limited(rl, "other@example.com", "198.51.100.1")).toBe(false)

    for (let i = 0; i < 20; i++) rl.claimLoginAttempt(`u${i}@example.com`, "203.0.113.5")
    expect(limited(rl, "fresh@example.com", "203.0.113.5")).toBe(true)

    vi.setSystemTime(T0 + 15 * MIN + 1)
    expect(limited(rl, "a@example.com", "203.0.113.5")).toBe(false)
  })

  it("lets a successful sign-in clear the email's count and give the address its attempt back", async () => {
    const rl = await fresh()
    for (let i = 0; i < 4; i++) rl.claimLoginAttempt("a@example.com", "192.0.2.1")
    rl.claimLoginAttempt("a@example.com", "192.0.2.1")!.succeeded()
    for (let i = 0; i < 4; i++) rl.claimLoginAttempt("a@example.com", "192.0.2.2")
    expect(limited(rl, "a@example.com", "192.0.2.2")).toBe(false)

    // An office of many users behind one address signs in all morning.
    for (let i = 0; i < 100; i++) rl.claimLoginAttempt(`u${i}@example.com`, "203.0.113.5")!.succeeded()
    expect(limited(rl, "fresh@example.com", "203.0.113.5")).toBe(false)
    expect(rl.rateLimitBucketCounts().ip).toBe(2) // the address that only succeeded left nothing
  })

  it("does not count an attempt that was cancelled", async () => {
    const rl = await fresh()
    for (let i = 0; i < 50; i++) rl.claimLoginAttempt("a@example.com", "192.0.2.1")!.cancel()
    expect(limited(rl, "a@example.com", "192.0.2.1")).toBe(false)
    expect(rl.rateLimitBucketCounts()).toMatchObject({ email: 0, ip: 0 })
  })

  it("gives an attempt back only to the window it was counted in", async () => {
    const rl = await fresh()
    const slow = rl.claimLoginAttempt("a@example.com", "192.0.2.1")!
    vi.setSystemTime(T0 + 15 * MIN + 1)
    for (let i = 0; i < 5; i++) rl.claimLoginAttempt("a@example.com", "192.0.2.1")
    slow.cancel()
    expect(limited(rl, "a@example.com", "198.51.100.1")).toBe(true)
  })
})

describe("the token limit", () => {
  it("stops an address after 20 failed tokens", async () => {
    const rl = await fresh()
    for (let i = 0; i < 19; i++) rl.recordTokenAuthFailure("192.0.2.1")
    expect(rl.isTokenAuthRateLimited("192.0.2.1")).toBe(false)
    rl.recordTokenAuthFailure("192.0.2.1")
    expect(rl.isTokenAuthRateLimited("192.0.2.1")).toBe(true)
    expect(rl.isTokenAuthRateLimited("192.0.2.2")).toBe(false)
  })
})

describe("buckets that have expired", () => {
  it("are swept by a later failure, not kept until the process restarts", async () => {
    const rl = await fresh()
    for (let i = 0; i < 1000; i++) rl.claimLoginAttempt(`user${i}@example.com`, `10.0.${i % 250}.${Math.floor(i / 250)}`)
    expect(rl.rateLimitBucketCounts()).toMatchObject({ email: 1000, ip: 1000 })

    vi.setSystemTime(T0 + 16 * MIN)
    rl.claimLoginAttempt("later@example.com", "192.0.2.50")
    expect(rl.rateLimitBucketCounts()).toMatchObject({ email: 1, ip: 1 })
  })

  it("are swept for the token limiter too", async () => {
    const rl = await fresh()
    for (let i = 0; i < 500; i++) rl.recordTokenAuthFailure(`10.1.${Math.floor(i / 250)}.${i % 250}`)
    expect(rl.rateLimitBucketCounts().token).toBe(500)
    vi.setSystemTime(T0 + 16 * MIN)
    rl.recordTokenAuthFailure("192.0.2.50")
    expect(rl.rateLimitBucketCounts().token).toBe(1)
  })

  it("are only swept when they have expired: a live window still counts", async () => {
    const rl = await fresh()
    for (let i = 0; i < 5; i++) rl.claimLoginAttempt("a@example.com", "192.0.2.1")
    vi.setSystemTime(T0 + 10 * MIN)
    rl.claimLoginAttempt("b@example.com", "192.0.2.2") // runs the sweep
    expect(rl.rateLimitBucketCounts().email).toBe(2)
    expect(limited(rl, "a@example.com", "198.51.100.1")).toBe(true)
  })

  it("are swept at most once a minute, so a flood does not scan the map on every failure", async () => {
    const rl = await fresh()
    rl.claimLoginAttempt("old@example.com", "192.0.2.1")
    vi.setSystemTime(T0 + 15 * MIN + 1)
    rl.claimLoginAttempt("a@example.com", "192.0.2.2") // sweeps: old is gone
    expect(rl.rateLimitBucketCounts().email).toBe(1)
    vi.setSystemTime(T0 + 15 * MIN + 1 + 30 * 1000)
    rl.claimLoginAttempt("b@example.com", "192.0.2.3") // under a minute since: no sweep needed, nothing wrongly dropped
    expect(rl.rateLimitBucketCounts().email).toBe(2)
  })
})

describe("the cap", () => {
  it("keeps each limiter to MAX_BUCKETS, dropping the oldest windows first", async () => {
    const rl = await fresh()
    for (let i = 0; i < 5; i++) rl.claimLoginAttempt("first@example.com", "192.0.2.1")
    expect(limited(rl, "first@example.com", "198.51.100.1")).toBe(true)

    for (let i = 0; i < rl.MAX_BUCKETS + 100; i++) rl.claimLoginAttempt(`flood${i}@example.com`, `fl-${i}`)
    expect(rl.rateLimitBucketCounts().email).toBe(rl.MAX_BUCKETS)
    expect(rl.rateLimitBucketCounts().ip).toBe(rl.MAX_BUCKETS)
    // The oldest window went; the newest are all still tracked.
    expect(limited(rl, "first@example.com", "198.51.100.1")).toBe(false)
    for (let i = 0; i < 4; i++) rl.claimLoginAttempt(`flood${rl.MAX_BUCKETS + 99}@example.com`, "192.0.2.77")
    expect(limited(rl, `flood${rl.MAX_BUCKETS + 99}@example.com`, "198.51.100.1")).toBe(true)
  })

  it("holds for the token limiter, which no password hash slows down", async () => {
    const rl = await fresh()
    for (let i = 0; i < rl.MAX_BUCKETS + 500; i++) rl.recordTokenAuthFailure(`addr-${i}`)
    expect(rl.rateLimitBucketCounts().token).toBe(rl.MAX_BUCKETS)
  })

  it("does not count a window that starts again as a new bucket", async () => {
    const rl = await fresh()
    rl.claimLoginAttempt("a@example.com", "192.0.2.1")
    vi.setSystemTime(T0 + 16 * MIN)
    for (let i = 0; i < 3; i++) rl.claimLoginAttempt("a@example.com", "192.0.2.1")
    expect(rl.rateLimitBucketCounts().email).toBe(1)
    expect(limited(rl, "a@example.com", "198.51.100.1")).toBe(false) // 3 failures in the new window
  })
})

import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"

vi.mock("@/lib/slack", () => ({ notifySlackSilentHosts: vi.fn(), notifySlackTokensExpiring: vi.fn() }))

import { notifySlackSilentHosts, notifySlackTokensExpiring, type SilentHost } from "@/lib/slack"
import { HOST_WATCH_KEY, checkExpiringTokens, checkSilentHosts, runHostWatch, silentBefore } from "@/lib/host-watch"

const silentSlack = vi.mocked(notifySlackSilentHosts)
const tokenSlack = vi.mocked(notifySlackTokensExpiring)

const HOUR = 60 * 60 * 1000
const now = new Date("2026-12-30T12:00:00Z")
const ago = (hours: number) => new Date(now.getTime() - hours * HOUR)

const host = (hostname: string, scheduledSeenAt: Date | null) =>
  prisma.asset.create({ data: { name: hostname, hostname, assetType: "host", osId: "debian", osVersionId: "12", osName: "Debian 12", scheduledSeenAt } })
/** heretix-management has been up since `since`, checked last at `checked`. */
const up = (since: Date, checked: Date) =>
  prisma.setting.create({ data: { key: HOST_WATCH_KEY, value: JSON.stringify({ upSince: since.toISOString(), checkedAt: checked.toISOString() }) } })
const announced = () => silentSlack.mock.calls.map(([hosts]) => hosts.map((h) => h.hostname))

beforeEach(async () => {
  await resetDb()
  silentSlack.mockReset().mockImplementation(async (hosts: SilentHost[]) => hosts.map((h) => h.id))
  tokenSlack.mockReset().mockResolvedValue(true)
})
afterAll(() => prisma.$disconnect())

describe("checkSilentHosts", () => {
  it("announces a scheduled host that missed two nights, once, and again after it came back and stopped", async () => {
    await up(ago(500), ago(1))
    const gone = await host("gone", ago(51))
    await host("one-night-missed", ago(49))
    await host("uploaded-by-hand", null)
    await checkSilentHosts(now)
    await checkSilentHosts(new Date(now.getTime() + HOUR / 2))
    expect(announced()).toEqual([["gone"]])

    // An import of a scheduled host does this (app/api/assets/route.ts).
    await prisma.asset.update({ where: { id: gone.id }, data: { scheduledSeenAt: ago(51), silentNotifiedAt: null } })
    await checkSilentHosts(new Date(now.getTime() + 0.75 * HOUR))
    expect(announced()).toEqual([["gone"], ["gone"]])
  })

  it("says nothing right after heretix-management was down: no host could report", async () => {
    await up(ago(500), ago(72))
    await host("web-01", ago(73))
    await checkSilentHosts(now)
    expect(announced()).toEqual([])
    // Up again for a day and still nothing from the host.
    for (let h = 1; h <= 26; h++) await checkSilentHosts(new Date(now.getTime() + h * HOUR))
    expect(announced()).toEqual([["web-01"]])
  })

  it("starts over when its own state is missing, broken or from the future", async () => {
    await host("web-01", ago(100))
    for (const value of [null, "{", '{"upSince":"x","checkedAt":"y"}', JSON.stringify({ upSince: ago(500), checkedAt: new Date(now.getTime() + 5 * HOUR) })]) {
      await prisma.setting.deleteMany()
      if (value !== null) await prisma.setting.create({ data: { key: HOST_WATCH_KEY, value } })
      await checkSilentHosts(now)
    }
    expect(announced()).toEqual([])
  })

  it("tries again when Slack was off or refused the message", async () => {
    await up(ago(500), ago(1))
    await host("web-01", ago(60))
    silentSlack.mockResolvedValueOnce([])
    await checkSilentHosts(now)
    silentSlack.mockRejectedValueOnce(new Error("Slack returned 500"))
    await expect(checkSilentHosts(now)).rejects.toThrow("500")
    await checkSilentHosts(now)
    await checkSilentHosts(now)
    expect(silentSlack).toHaveBeenCalledTimes(3)
  })

  it("does not mark a host that reported while the message was sent", async () => {
    await up(ago(500), ago(1))
    const web = await host("web-01", ago(60))
    silentSlack.mockImplementationOnce(async (hosts) => {
      await prisma.asset.update({ where: { id: web.id }, data: { scheduledSeenAt: now } })
      return hosts.map((h) => h.id)
    })
    await checkSilentHosts(now)
    expect((await prisma.asset.findUniqueOrThrow({ where: { id: web.id } })).silentNotifiedAt).toBeNull()
  })
})

describe("silentBefore, for the Assets page", () => {
  it("judges as the notice does, and changes nothing", async () => {
    expect(await silentBefore(now)).toBeNull()
    expect(await prisma.setting.count()).toBe(0)
    await up(ago(26), ago(1))
    expect(await silentBefore(now)).toEqual(ago(50))
    // No check for more than three hours: this server was down, or its scheduler is.
    expect(await silentBefore(new Date(now.getTime() + 3 * HOUR))).toBeNull()
  })
})

describe("checkExpiringTokens", () => {
  const token = (name: string, createdDaysAgo: number, expiresInDays: number, revokedAt: Date | null = null) =>
    prisma.apiToken.create({ data: { name, tokenHash: name, prefix: "hx_", scopes: ["import"], createdAt: ago(createdDaysAgo * 24), expiresAt: ago(-expiresInDays * 24), revokedAt } })

  it("announces a token that ends within 14 days, once", async () => {
    await token("soon", 351, 14)
    await token("later", 350, 15)
    await token("ended", 366, -1)
    await token("revoked", 360, 5, now)
    await token("made-short", 1, 6)
    await checkExpiringTokens(now)
    await checkExpiringTokens(now)
    expect(tokenSlack.mock.calls.map(([t]) => t.map((x) => x.name))).toEqual([["soon"]])
  })

  it("tries again when Slack was off", async () => {
    await token("soon", 360, 5)
    tokenSlack.mockResolvedValueOnce(false)
    await checkExpiringTokens(now)
    await checkExpiringTokens(now)
    await checkExpiringTokens(now)
    expect(tokenSlack).toHaveBeenCalledTimes(2)
  })
})

it("runs the token check although the host check failed", async () => {
  await up(ago(500), ago(1))
  await host("web-01", ago(60))
  silentSlack.mockRejectedValue(new Error("Slack returned 500"))
  await prisma.apiToken.create({ data: { name: "soon", tokenHash: "h", prefix: "hx_", scopes: ["import"], createdAt: ago(8000), expiresAt: ago(-24) } })
  await runHostWatch(now)
  expect(tokenSlack).toHaveBeenCalledTimes(1)
})

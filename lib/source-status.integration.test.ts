import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"

vi.mock("@/lib/heretix-api", () => ({ getSourceStatus: vi.fn() }))
vi.mock("@/lib/slack", () => ({ notifySlackSourceChanges: vi.fn() }))

import { getSourceStatus, type SourceStatus } from "@/lib/heretix-api"
import { notifySlackSourceChanges } from "@/lib/slack"
import { checkSourceStatus, getStoredSourceStatus } from "@/lib/source-status"

const mockedStatus = getSourceStatus as unknown as ReturnType<typeof vi.fn>
const mockedSlack = notifySlackSourceChanges as unknown as ReturnType<typeof vi.fn>

const nvd = (state: SourceStatus["state"], consecutiveFailures = 0): SourceStatus => ({
  source: "nvd", label: "NVD", state, lastSuccessAt: null, lastRunAt: null, consecutiveFailures, error: null, fetchFailed: null,
})

describe("checkSourceStatus", () => {
  beforeEach(async () => {
    await resetDb()
    mockedStatus.mockReset()
    mockedSlack.mockReset().mockResolvedValue(true)
  })
  afterAll(() => prisma.$disconnect())

  it("keeps the answer, and announces a failing source once and its recovery once", async () => {
    mockedStatus.mockResolvedValue([nvd("failed", 2)])
    await checkSourceStatus()
    await checkSourceStatus()
    expect(mockedSlack).toHaveBeenCalledTimes(1)
    expect(mockedSlack.mock.calls[0][0].failing.map((s: SourceStatus) => s.source)).toEqual(["nvd"])
    expect((await getStoredSourceStatus())?.sources).toEqual([nvd("failed", 2)])

    mockedStatus.mockResolvedValue([nvd("ok")])
    await checkSourceStatus()
    expect(mockedSlack).toHaveBeenCalledTimes(2)
    expect(mockedSlack.mock.calls[1][0].recovered.map((s: SourceStatus) => s.source)).toEqual(["nvd"])
  })

  it("keeps what it knew when heretix-api cannot be reached, without announcing anything", async () => {
    mockedStatus.mockResolvedValue([nvd("failed", 2)])
    await checkSourceStatus()
    mockedStatus.mockRejectedValue(new Error("fetch failed"))
    const status = await checkSourceStatus()
    expect(status).toMatchObject({ error: "fetch failed", notified: ["nvd"], sources: [nvd("failed", 2)] })

    mockedStatus.mockResolvedValue([nvd("failed", 3)])
    await checkSourceStatus()
    expect(mockedSlack).toHaveBeenCalledTimes(1)
  })

  it("records an older heretix-api that does not say", async () => {
    mockedStatus.mockResolvedValue(null)
    expect(await checkSourceStatus()).toMatchObject({ sources: null, unsupported: true })
    expect(mockedSlack).not.toHaveBeenCalled()
  })

  it("announces the problems again once Slack takes the message", async () => {
    mockedStatus.mockResolvedValue([nvd("stale")])
    mockedSlack.mockResolvedValue(false)
    expect((await checkSourceStatus()).notified).toEqual([])
    mockedSlack.mockRejectedValue(new Error("Slack returned 500"))
    expect((await checkSourceStatus()).notified).toEqual([])
    mockedSlack.mockResolvedValue(true)
    expect((await checkSourceStatus()).notified).toEqual(["nvd"])
    expect(mockedSlack).toHaveBeenCalledTimes(3)
  })
})

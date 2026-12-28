import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"

const settings: { key: string; value: string }[] = []
const tagNames: string[] = []
vi.mock("@/lib/db", () => ({
  prisma: {
    setting: { findMany: vi.fn(async () => settings) },
    tag: { findMany: vi.fn(async () => tagNames.map((name) => ({ name }))) },
  },
}))

import { buildScanFailureMessage, notifySlackIfNeeded, notifySlackScanNotRun, testSlackWebhook, type AlertSummary } from "./slack"

const fetchMock = vi.fn()

beforeEach(() => {
  settings.length = 0
  tagNames.length = 0
  settings.push(
    { key: "SLACK_ENABLED", value: "true" },
    { key: "SLACK_WEBHOOK_URL", value: "https://hooks.slack.test/x" },
  )
  fetchMock.mockReset().mockResolvedValue({ ok: true })
  vi.stubGlobal("fetch", fetchMock)
})
afterEach(() => vi.unstubAllGlobals())

const alert = (over: Partial<AlertSummary> = {}): AlertSummary => ({
  packageName: "openssl",
  packageVersion: "3.0.2",
  externalId: "CVE-2026-0001",
  severity: "HIGH",
  cvssScore: 7.5,
  note: "fixed in 3.0.13",
  ...over,
})

const sentText = () => JSON.parse(fetchMock.mock.calls[0][1].body).text as string

describe("Slack notice: a fix appeared", () => {
  it("lists each alert with the version that fixes it", async () => {
    await notifySlackIfNeeded({ assetName: "web-01", assetTagIds: [], triggerType: "fix_available", alerts: [alert()] })
    const text = sentText()
    expect(text).toContain("1 alert(s) now have a fix* on *web-01*")
    expect(text).toContain("CVE-2026-0001  openssl 3.0.2  HIGH  (fixed in 3.0.13)")
  })

  it("shows ten and counts the rest", async () => {
    const many = Array.from({ length: 13 }, (_, i) => alert({ externalId: `CVE-2026-${1000 + i}` }))
    await notifySlackIfNeeded({ assetName: "web-01", assetTagIds: [], triggerType: "fix_available", alerts: many })
    const text = sentText()
    expect(text).toContain("13 alert(s) now have a fix")
    expect(text).toContain("CVE-2026-1009")
    expect(text).not.toContain("CVE-2026-1010")
    expect(text).toContain("…and 3 more")
  })

  it("obeys the minimum severity, unlike a KEV addition", async () => {
    settings.push({ key: "SLACK_MIN_SEVERITY", value: "HIGH" })
    await notifySlackIfNeeded({
      assetName: "web-01", assetTagIds: [], triggerType: "fix_available",
      alerts: [alert({ severity: "MEDIUM", cvssScore: 5.0 })],
    })
    expect(fetchMock).not.toHaveBeenCalled()
    await notifySlackIfNeeded({
      assetName: "web-01", assetTagIds: [], triggerType: "fix_available",
      alerts: [alert({ severity: "MEDIUM", cvssScore: 5.0 }), alert({ externalId: "CVE-2026-0002" })],
    })
    expect(sentText()).toContain("1 alert(s) now have a fix")
    expect(sentText()).toContain("CVE-2026-0002")
  })

  it("still announces a reopened alert as before", async () => {
    await notifySlackIfNeeded({ assetName: "web-01", assetTagIds: [], triggerType: "reopened", alerts: [alert({ note: "fix now available: 3.0.13" })] })
    expect(sentText()).toContain("1 alert(s) reopened* on *web-01*")
    expect(sentText()).toContain("(fix now available: 3.0.13)")
  })
})

describe("Slack notice counted by source package (SLACK_COUNT_UNIT)", () => {
  const kernel = (name: string, over: Partial<AlertSummary> = {}) =>
    alert({ packageName: name, packageVersion: "5.14.0-611.el9", sourcePackage: "kernel", externalId: "CVE-2026-7000", note: undefined, ...over })
  const binaries = ["kernel", "kernel-core", "kernel-modules"]

  it("lists every binary package's alert by default", async () => {
    await notifySlackIfNeeded({ assetName: "rhel-01", assetTagIds: [], triggerType: "kev_added", alerts: binaries.map((b) => kernel(b)) })
    const text = sentText()
    expect(text).toContain("3 alert(s) added to CISA KEV* on")
    expect(text).toContain("CVE-2026-7000  kernel-core 5.14.0-611.el9  HIGH")
  })

  it("lists one line per source package, version and vulnerability, and says it counts that way", async () => {
    settings.push({ key: "SLACK_COUNT_UNIT", value: "source" })
    const alerts = [
      kernel("kernel"),
      kernel("kernel-core", { severity: "CRITICAL", cvssScore: 9.8 }),
      kernel("kernel-modules"),
      alert(), // openssl, a package of its own
    ]
    await notifySlackIfNeeded({ assetName: "rhel-01", assetTagIds: [], triggerType: "kev_added", alerts })
    const text = sentText()
    expect(text).toContain("2 alert(s) added to CISA KEV (by source package)* on *rhel-01*")
    // The most severe member's severity, named after the source package.
    expect(text).toContain("CVE-2026-7000  kernel 5.14.0-611.el9 (3 packages)  CRITICAL")
    expect(text).toContain("CVE-2026-0001  openssl 3.0.2  HIGH")
    expect(text).not.toContain("kernel-core")
  })

  it("counts new alerts by source package too", async () => {
    settings.push({ key: "SLACK_COUNT_UNIT", value: "source" })
    await notifySlackIfNeeded({ assetName: "rhel-01", assetTagIds: [], triggerType: "detected", alerts: binaries.map((b) => kernel(b)) })
    const text = sentText()
    expect(text).toContain("1 new alert(s) detected (by source package)")
    expect(text).toContain("🟠 HIGH 1")
    expect(text).toContain("🟠 CVE-2026-7000  kernel 5.14.0-611.el9 (3 packages)  HIGH")
  })
})

describe("Slack notice: shared summary format", () => {
  const detected = (alerts: AlertSummary[], tags: string[] = []) => {
    tagNames.push(...tags)
    return notifySlackIfNeeded({ assetName: "web-01", assetTagIds: tags.map((t) => `id-${t}`), triggerType: "detected", alerts })
  }

  it("counts per severity, lists the ten most severe, and sums up the packages", async () => {
    const many = [
      ...Array.from({ length: 12 }, (_, i) => alert({ externalId: `CVE-2026-${2000 + i}`, packageName: "glibc", severity: "MEDIUM", cvssScore: 5, note: undefined })),
      alert({ externalId: "CVE-2026-9001", severity: "CRITICAL", cvssScore: 9.8, note: undefined }),
    ]
    await detected(many)
    const text = sentText()
    expect(text).toContain("🔴 CRITICAL 1  |  🟡 MEDIUM 12")
    expect(text.indexOf("CVE-2026-9001")).toBeLessThan(text.indexOf("CVE-2026-2000"))
    expect(text).toContain("…and 3 more")
    expect(text).toContain("Most affected packages\nglibc (12), openssl (1)")
  })

  it("puts a KEV entry first among equal scores and marks it", async () => {
    await detected([
      alert({ externalId: "CVE-2026-0002", note: undefined }),
      alert({ externalId: "CVE-2026-0003", isKev: true, note: undefined }),
    ])
    const text = sentText()
    expect(text.indexOf("CVE-2026-0003")).toBeLessThan(text.indexOf("CVE-2026-0002"))
    expect(text).toContain("CVE-2026-0003  openssl 3.0.2  HIGH  🔥 KEV")
    expect(text).not.toContain("CVE-2026-0002  openssl 3.0.2  HIGH  🔥")
  })

  it("names the asset's tags, five at most, and leaves the line out without any", async () => {
    await detected([alert()], ["a", "b", "c", "d", "e", "f", "g"])
    expect(sentText()).toContain("Tags: a, b, c, d, e (+2)")
    fetchMock.mockClear()
    tagNames.length = 0
    await detected([alert()])
    expect(sentText()).not.toContain("Tags:")
  })

  it("skips the package summary when there is one package", async () => {
    await detected([alert({ note: undefined }), alert({ externalId: "CVE-2026-0009", note: undefined })])
    expect(sentText()).not.toContain("Most affected packages")
  })
})

describe("names in a Slack message", () => {
  it("cannot mention the channel, make a link or start a line", async () => {
    const bad = "<!channel>\n<https://example.test|a> &"
    const safe = "&lt;!channel&gt; &lt;https://example.test|a&gt; &amp;"
    tagNames.push(bad)
    for (const triggerType of ["detected", "scan_held"] as const) {
      fetchMock.mockClear()
      await notifySlackIfNeeded({ assetName: bad, assetTagIds: ["t"], triggerType, alerts: [
        alert({ packageName: bad, packageVersion: bad, externalId: bad, note: bad }), alert(),
      ] })
      const text = sentText()
      expect(text).not.toMatch(/[<>]/)
      expect(text).toContain(`on *${safe}*`)
      expect(text).toContain(`Tags: ${safe}`)
    }
    const failed = buildScanFailureMessage(1, [{ assetName: bad, error: "<!here> down" }])
    expect(failed).not.toMatch(/[<>]/)
    expect(failed).toContain("&lt;!here&gt; down")
  })
})

describe("a message Slack did not take", () => {
  const logged = vi.spyOn(console, "log").mockImplementation(() => {})
  beforeEach(() => { logged.mockClear(); vi.useFakeTimers() })
  afterEach(() => vi.useRealTimers())
  const notify = () => notifySlackIfNeeded({ assetName: "web-01", assetTagIds: [], triggerType: "detected", alerts: [alert()] })
  const answer = (status: number, headers: Record<string, string> = {}) => new Response("no_service", { status, headers })

  it("is logged with the asset and the reason, and the caller goes on", async () => {
    fetchMock.mockResolvedValue(answer(404))
    await notify()
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(JSON.parse(logged.mock.calls[0][0])).toMatchObject({
      level: "warn", msg: "Slack notification not sent", message: "detected", asset: "web-01", alerts: 1, error: "Slack returned 404",
    })
  })

  it("is logged without the webhook URL when the request itself fails", async () => {
    fetchMock.mockRejectedValue(new TypeError("Failed to parse URL from https://hooks.slack.test/x"))
    await notify()
    expect(logged.mock.calls[0][0]).toContain("Failed to parse URL from the webhook URL")
    expect(logged.mock.calls[0][0]).not.toContain("hooks.slack.test")
  })

  it("is sent again once after the wait a 429 asks for", async () => {
    fetchMock.mockResolvedValueOnce(answer(429, { "retry-after": "2" })).mockResolvedValueOnce(answer(200))
    const sent = notify()
    await vi.advanceTimersByTimeAsync(1_900)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(200)
    await sent
    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect(logged).not.toHaveBeenCalled()
  })

  it("is given up after the second 429, and waited for 30 s at most", async () => {
    fetchMock.mockImplementation(async () => answer(429, { "retry-after": "3600" }))
    const sent = notify()
    await vi.advanceTimersByTimeAsync(30_000)
    await sent
    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect(logged.mock.calls[0][0]).toContain("Slack returned 429")
  })

  it("is an error for the system messages, whose caller logs it, and for the test button at once", async () => {
    fetchMock.mockImplementation(async () => answer(404))
    await expect(notifySlackScanNotRun("x")).rejects.toThrow("Slack returned 404")
    fetchMock.mockImplementation(async () => answer(429))
    await expect(testSlackWebhook("https://hooks.slack.test/x")).rejects.toThrow("Slack returned 429")
  })
})

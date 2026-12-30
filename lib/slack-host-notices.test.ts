import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"

const settings: { key: string; value: string }[] = []
vi.mock("@/lib/db", () => ({
  prisma: {
    setting: { findMany: vi.fn(async () => settings) },
    tag: { findMany: vi.fn(async () => [{ name: "production" }]) },
  },
}))

import { buildRunMessage, notifySlackRun, notifySlackSilentHosts, notifySlackTokensExpiring } from "./slack"
import { parseRunReport, type RunReport } from "./remediation-run"

const fetchMock = vi.fn()
beforeEach(() => {
  settings.length = 0
  settings.push({ key: "SLACK_ENABLED", value: "true" }, { key: "SLACK_WEBHOOK_URL", value: "https://hooks.slack.test/x" })
  fetchMock.mockReset().mockResolvedValue({ ok: true })
  vi.stubGlobal("fetch", fetchMock)
})
afterEach(() => vi.unstubAllGlobals())
const sent = () => fetchMock.mock.calls.map((c) => JSON.parse(c[1].body).text as string)

const step = (sourcePackage: string, status = "applied", result = "fixed") => ({ sourcePackage, status, result, findings: { total: 1, kev: 1 } })
const run = (over: object = {}): RunReport => {
  const parsed = parseRunReport({
    schema: 1, hostname: "web-01", result: "all-fixed", exitCode: 0, steps: [step("openssl"), step("vim", "skipped", "")],
    alerts: { before: { open: 12, kev: 2 }, after: { open: 4, kev: 0 } }, restart: { services: ["nginx.service"], processes: [] }, reboot: false, ...over,
  })
  if ("error" in parsed) throw new Error(parsed.error)
  return parsed.report
}

describe("updates applied", () => {
  it("says what was fixed and what is left to do", () => {
    const text = buildRunMessage("Web 01", run({ reboot: true }), ["production"])
    expect(text).toContain("🛠️ *Web 01* reports that it applied updates\nTags: production\n")
    expect(text).toContain("✅ Fixed: `openssl`\nOpen findings: 12 → 4 (KEV 2 → 0)")
    expect(text).toContain("🔄 Reboot the host\n🔄 Restart `nginx.service`")
    expect(text).not.toContain("vim")
  })

  it("puts what went wrong in the headline", () => {
    const text = buildRunMessage("Web 01", run({ steps: [step("openssl"), step("curl", "applied", "not-fixed"), step("glibc", "failed", "not-fixed")] }))
    expect(text).toContain("⚠️ *Web 01* reports that it applied updates, not all with success")
    expect(text).toContain("❌ Not fixed: `curl`\n❌ Failed: `glibc`")
  })

  // A stolen token with the remediate scope can send any report.
  it("gives a forged report no link, mention or formatting", () => {
    const text = buildRunMessage("<!channel> x", run({
      steps: [step("evil.example.com"), step("<!here>"), step("a`b"), step("x\n*Click*")],
      restart: { services: ["login.example.com", "<https://evil.example.com|Sign in>"], processes: ["evil.example.com"] },
    }))
    expect(text).not.toMatch(/<[!@#h]/)
    expect(text.replace(/`[^`\n]*`/g, "")).not.toContain("example.com")
    expect(text).not.toContain("*Click*")
  })

  it("cuts a long list", () => {
    const text = buildRunMessage("w", run({ steps: Array.from({ length: 900 }, (_, i) => step(`p${i}`)) }))
    expect(text).toContain("(+890)")
    expect(text.length).toBeLessThan(1000)
  })

  it("is sent for an apply only, whatever the minimum severity, and follows the tag filter", async () => {
    settings.push({ key: "SLACK_MIN_SEVERITY", value: "CRITICAL" })
    await notifySlackRun({ name: "w", tagIds: [] }, run({ steps: [step("vim", "skipped", "")] }))
    expect(sent()).toHaveLength(0)
    await notifySlackRun({ name: "w", tagIds: [] }, run())
    expect(sent()).toHaveLength(1)
    settings.push({ key: "SLACK_FILTER_TYPE", value: "tag" }, { key: "SLACK_TAG_IDS", value: '["t1"]' })
    await notifySlackRun({ name: "w", tagIds: ["t2"] }, run())
    expect(sent()).toHaveLength(1)
    await notifySlackRun({ name: "w", tagIds: ["t1"] }, run())
    expect(sent()).toHaveLength(2)
  })

  it("does not throw when Slack refuses it", async () => {
    fetchMock.mockResolvedValue({ ok: false, status: 500 })
    await expect(notifySlackRun({ name: "w", tagIds: [] }, run())).resolves.toBeUndefined()
  })
})

describe("silent hosts", () => {
  const host = (id: string, tagIds: string[] = []) => ({ id, name: `Host ${id}`, hostname: `${id}.example.com`, lastReport: new Date("2026-12-28T02:11:30Z"), tagIds })

  it("names the hosts in one message and returns those it announced", async () => {
    expect(await notifySlackSilentHosts([host("a"), host("b")])).toEqual(["a", "b"])
    expect(sent()).toHaveLength(1)
    expect(sent()[0]).toContain("🔇 *2 host(s) stopped reporting*")
    expect(sent()[0]).toContain("• *Host a* (`a.example.com`): last report 2026-12-28 02:11 UTC")
  })

  it("leaves out what the tag filter leaves out, and sends nothing with Slack off", async () => {
    settings.push({ key: "SLACK_FILTER_TYPE", value: "tag" }, { key: "SLACK_TAG_IDS", value: '["t1"]' })
    expect(await notifySlackSilentHosts([host("a"), host("b", ["t1"])])).toEqual(["b"])
    settings[0] = { key: "SLACK_ENABLED", value: "false" }
    expect(await notifySlackSilentHosts([host("b", ["t1"])])).toEqual([])
    expect(sent()).toHaveLength(1)
  })
})

it("names the tokens that expire, never the secret or its prefix", async () => {
  const token = { name: "nightly", scopes: ["import", "scan"], expiresAt: new Date("2027-01-10T00:00:00Z"), lastUsedAt: new Date("2026-12-30T02:00:00Z"), prefix: "hx_abcde" }
  expect(await notifySlackTokensExpiring([token])).toBe(true)
  expect(sent()[0]).toContain("• *nightly* (import, scan): expires 2027-01-10, last used 2026-12-30")
  expect(sent()[0]).not.toContain("hx_abcde")
})

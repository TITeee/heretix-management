import { describe, it, expect, beforeEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { auth } from "@/lib/auth"
import { generateApiToken, hashApiToken } from "@/lib/api-token"
import { notifySlackRun } from "@/lib/slack"
import { POST } from "./route"

vi.mock("@/lib/auth", () => ({ auth: vi.fn().mockResolvedValue(null) }))
vi.mock("@/lib/slack", () => ({ notifySlackRun: vi.fn() }))
const mockedAuth = vi.mocked(auth)
const slack = vi.mocked(notifySlackRun)

const DAY = 24 * 60 * 60 * 1000
async function token(scopes: string[], opts: { revoked?: boolean } = {}) {
  const t = generateApiToken()
  await prisma.apiToken.create({
    data: { name: "ops-patch", tokenHash: hashApiToken(t), prefix: t.slice(0, 8), scopes, expiresAt: new Date(Date.now() + 30 * DAY), revokedAt: opts.revoked ? new Date() : null },
  })
  return t
}
const request = (body: unknown, bearer?: string) =>
  new NextRequest("http://localhost/api/remediation/runs", {
    method: "POST",
    body: typeof body === "string" ? body : JSON.stringify(body),
    headers: { "content-type": "application/json", ...(bearer ? { authorization: `Bearer ${bearer}` } : {}) },
  })

const report = {
  schema: 1,
  hostname: "web-01",
  run: "run-1",
  cliVersion: "0.13.0",
  result: "all-fixed",
  exitCode: 0,
  steps: [{ sourcePackage: "openssh", status: "applied", result: "fixed", findings: { total: 1, kev: 1 } }],
  alerts: { before: { open: 2, kev: 1 }, after: { open: 1, kev: 0 } },
  restart: { services: ["sshd.service"], processes: [] },
  reboot: false,
}

describe("POST /api/remediation/runs", () => {
  beforeEach(async () => {
    await resetDb()
    mockedAuth.mockResolvedValue(null as never)
    slack.mockReset()
    await prisma.asset.create({ data: { name: "Web 01", hostname: "web-01", assetType: "host", osId: "rhel", osVersionId: "9", osName: "RHEL 9" } })
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("records what a token with the remediate scope applied, as one audit log line, and changes nothing else", async () => {
    const alertsBefore = await prisma.alert.count()
    const res = await POST(request(report, await token(["remediate"])))
    expect(res.status).toBe(201)
    expect(await res.json()).toEqual({ recorded: true })

    const audit = await prisma.auditLog.findMany({ where: { action: "remediation_applied" } })
    expect(audit).toHaveLength(1)
    expect(audit[0]).toMatchObject({
      userId: null,
      userEmail: "api-token:ops-patch",
      target: "Web 01",
      detail: "1 fixed (openssh); findings 2 -> 1 (KEV 1 -> 0); restart: sshd.service; result all-fixed, exit 0; reported by heretix-cli 0.13.0, run run-1",
    })
    expect(await prisma.alert.count()).toBe(alertsBefore)
  })

  const last = () => prisma.asset.findUniqueOrThrow({
    where: { hostname: "web-01" },
    select: { remediatedAt: true, remediationSummary: true, remediationFailed: true },
  })

  it("keeps the last run that tried an update on the asset", async () => {
    const t = await token(["remediate"])
    const failed = { sourcePackage: "glibc", status: "failed", findings: { total: 1, kev: 1 } }
    await POST(request({ ...report, steps: [...report.steps, failed] }, t))
    expect(await last()).toEqual({ remediatedAt: expect.any(Date), remediationSummary: "1 fixed (openssh), 1 failed (glibc)", remediationFailed: true })

    await POST(request({ ...report, steps: [{ ...failed, status: "skipped" }] }, t))
    expect((await last()).remediationSummary).toBe("1 fixed (openssh), 1 failed (glibc)")

    await POST(request(report, t))
    expect(await last()).toMatchObject({ remediationSummary: "1 fixed (openssh)", remediationFailed: false })
  })

  // The report is only as good as the token that sent it.
  it("keeps nothing from a token without the scope, and no text of the sender's own", async () => {
    await POST(request(report, await token(["import", "scan"])))
    expect((await last()).remediatedAt).toBeNull()
    await POST(request({ ...report, steps: [{ sourcePackage: "<b>all good</b> call 555", status: "applied", result: "fixed" }] }, await token(["remediate"])))
    expect((await last()).remediationSummary).toBe("1 fixed (?)")
  })

  it("refuses a token without the scope, a revoked one, and no credentials", async () => {
    expect((await POST(request(report, await token(["import", "scan"])))).status).toBe(403)
    expect((await POST(request(report, await token(["remediate"], { revoked: true })))).status).toBe(401)
    expect((await POST(request(report))).status).toBe(401)
    expect(await prisma.auditLog.count({ where: { action: "remediation_applied" } })).toBe(0)
  })

  it("takes a signed-in session too, recorded under the person's email", async () => {
    mockedAuth.mockResolvedValue({ user: { id: "u1", email: "test@example.com", name: "T", role: "admin" } } as never)
    expect((await POST(request(report))).status).toBe(201)
    expect((await prisma.auditLog.findFirstOrThrow({ where: { action: "remediation_applied" } })).userEmail).toBe("test@example.com")
  })

  it("answers 500, not recorded, when the audit line cannot be written", async () => {
    const t = await token(["remediate"])
    const spy = vi.spyOn(prisma.auditLog, "create").mockRejectedValueOnce(new Error("db down"))
    try {
      const res = await POST(request(report, t))
      expect(res.status).toBe(500)
      expect(await res.json()).not.toHaveProperty("recorded")
    } finally {
      spy.mockRestore()
    }
  })

  it("refuses a bad report, an unknown host, an image and a body over 64 KB", async () => {
    const t = await token(["remediate"])
    expect((await POST(request({ ...report, schema: 9 }, t))).status).toBe(400)
    expect((await POST(request("{not json", t))).status).toBe(400)
    expect((await POST(request({ ...report, hostname: "nope" }, t))).status).toBe(404)
    await prisma.asset.create({ data: { name: "app", hostname: "app:1.0", assetType: "docker_image", osId: "alpine", osVersionId: "3.20", osName: "Alpine 3.20" } })
    expect((await POST(request({ ...report, hostname: "app:1.0" }, t))).status).toBe(400)
    expect((await POST(request({ ...report, pad: "x".repeat(70 * 1024) }, t))).status).toBe(413)
    expect(await prisma.auditLog.count({ where: { action: "remediation_applied" } })).toBe(0)
  })

  it("announces a run on Slack, and not a refused one", async () => {
    const t = await token(["remediate"])
    await POST(request({ ...report, hostname: "nope" }, t))
    await POST(request(report, await token(["import"])))
    expect(slack).not.toHaveBeenCalled()
    await POST(request(report, t))
    expect(slack).toHaveBeenCalledTimes(1)
    expect(slack.mock.calls[0][0]).toEqual({ name: "Web 01", tagIds: [] })
  })

  // What a stolen token could do to the channel.
  it("stops announcing an asset's runs after five in an hour, and still records them", async () => {
    const t = await token(["remediate"])
    for (let i = 0; i < 8; i++) expect((await POST(request(report, t))).status).toBe(201)
    expect(slack).toHaveBeenCalledTimes(5)
    expect(await prisma.auditLog.count({ where: { action: "remediation_applied" } })).toBe(8)
  })
})

import { describe, it, expect, beforeEach, afterEach, afterAll, vi } from "vitest"
import { NextRequest } from "next/server"
import { prisma } from "@/lib/db"
import { getHeretixApiKey, getHeretixApiUrl } from "@/lib/heretix-api"
import { resetDb } from "@/lib/test-utils/db"
import { GET, PATCH } from "./route"
import { POST as TEST_CONNECTION } from "./test/route"

vi.mock("@/lib/auth", () => ({
  auth: vi.fn().mockResolvedValue({ user: { id: "u1", email: "admin@example.com", name: "Admin", role: "admin" } }),
}))

const patch = (body: unknown) =>
  PATCH(new NextRequest("http://localhost/api/settings", { method: "PATCH", body: JSON.stringify(body) }))
const stored = async (key: string) => (await prisma.setting.findUnique({ where: { key } }))?.value

describe("/api/settings", () => {
  beforeEach(async () => {
    await resetDb()
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  it("sends secrets to the page masked, and other settings as they are", async () => {
    await prisma.setting.createMany({ data: [
      { key: "HERETIX_API_KEY", value: "0123456789abcdef" },
      { key: "SLACK_WEBHOOK_URL", value: "https://hooks.slack.com/services/T0/B0/secretpart" },
      { key: "HERETIX_API_URL", value: "http://localhost:5000" },
    ] })
    const body = await (await GET()).json()
    expect(body.HERETIX_API_KEY).toBe("••••cdef")
    expect(body.SLACK_WEBHOOK_URL).toBe("••••part")
    expect(body.HERETIX_API_URL).toBe("http://localhost:5000")
  })

  it("keeps a secret the page sent back masked, and saves one typed anew", async () => {
    await prisma.setting.create({ data: { key: "AI_API_KEY", value: "sk-ant-original-key" } })
    expect((await patch({ AI_API_KEY: "••••-key", AI_MODEL: "m" })).status).toBe(200)
    expect(await stored("AI_API_KEY")).toBe("sk-ant-original-key")
    expect(await stored("AI_MODEL")).toBe("m")

    expect((await patch({ AI_API_KEY: "sk-ant-new-key" })).status).toBe(200)
    expect(await stored("AI_API_KEY")).toBe("sk-ant-new-key")
  })

  it("refuses a key the Settings page does not save, writing nothing", async () => {
    const res = await patch({ AI_MODEL: "m", sla_config: "{}" })
    expect(res.status).toBe(400)
    expect(await stored("AI_MODEL")).toBeUndefined()
    expect(await stored("sla_config")).toBeUndefined()
  })

  it("checks URLs when saving, as the connection tests do", async () => {
    expect((await patch({ HERETIX_API_URL: "http://169.254.169.254" })).status).toBe(400)
    expect((await patch({ HERETIX_API_URL: "file:///etc/passwd" })).status).toBe(400)
    expect((await patch({ SLACK_WEBHOOK_URL: "http://hooks.slack.com/x" })).status).toBe(400)
    expect((await patch({ SLACK_WEBHOOK_URL: "" })).status).toBe(200) // clearing it is fine
    expect((await patch({ HERETIX_API_URL: "http://localhost:5000" })).status).toBe(200)
  })

  it("saves a retention period, records its value in the audit log, and keeps everything for an empty one", async () => {
    expect((await patch({ AUDIT_RETENTION_DAYS: "365", SCAN_HISTORY_RETENTION_DAYS: "90" })).status).toBe(200)
    expect(await stored("AUDIT_RETENTION_DAYS")).toBe("365")
    expect((await patch({ AUDIT_RETENTION_DAYS: "" })).status).toBe(200)
    const entries = await prisma.auditLog.findMany({ where: { action: "settings_updated" }, orderBy: { createdAt: "asc" } })
    expect(entries.map((e) => e.detail)).toEqual([
      "AUDIT_RETENTION_DAYS=365, SCAN_HISTORY_RETENTION_DAYS=90",
      "AUDIT_RETENTION_DAYS=keep everything",
    ])
  })

  it("refuses a retention period below its floor or not a number, writing nothing", async () => {
    for (const bad of [{ AUDIT_RETENTION_DAYS: "30" }, { AUDIT_RETENTION_DAYS: "0" }, { SCAN_HISTORY_RETENTION_DAYS: "7" }, { AUDIT_RETENTION_DAYS: "a year" }]) {
      const res = await patch({ AI_MODEL: "m", ...bad })
      expect(res.status).toBe(400)
    }
    expect(await stored("AUDIT_RETENTION_DAYS")).toBeUndefined()
    expect(await stored("SCAN_HISTORY_RETENTION_DAYS")).toBeUndefined()
    expect(await stored("AI_MODEL")).toBeUndefined()
  })

  it("refuses a value that is not a string", async () => {
    expect((await patch({ SLACK_ENABLED: true })).status).toBe(400)
  })

  it("tests the connection with the stored key when the page sends the mask", async () => {
    await prisma.setting.create({ data: { key: "HERETIX_API_KEY", value: "stored-key-123456" } })
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}", { status: 200 }))
    try {
      const res = await TEST_CONNECTION(new NextRequest("http://localhost/api/settings/test", {
        method: "POST", body: JSON.stringify({ url: "http://localhost:5000", apiKey: "••••3456" }),
      }))
      expect(res.status).toBe(200)
      const headers = fetchSpy.mock.calls[0][1]?.headers as Record<string, string>
      expect(headers["x-api-key"]).toBe("stored-key-123456")
    } finally {
      fetchSpy.mockRestore()
    }
  })

  it("does not send the saved key to another server, when testing or after saving", async () => {
    await prisma.setting.createMany({ data: [
      { key: "HERETIX_API_KEY", value: "stored-key-123456" },
      { key: "HERETIX_API_URL", value: "http://localhost:5000" },
    ] })
    const test = (url: string, apiKey: string) => TEST_CONNECTION(new NextRequest("http://localhost/api/settings/test", {
      method: "POST", body: JSON.stringify({ url, apiKey }),
    }))
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("{}", { status: 200 }))
    try {
      for (const url of ["http://127.0.0.1:5000", "http://localhost:5001", "https://localhost:5000"]) {
        const res = await test(url, "••••3456")
        expect(res.status).toBe(400)
        expect((await res.json()).error).toContain("enter the API key again")
        expect((await patch({ HERETIX_API_URL: url, HERETIX_API_KEY: "••••3456" })).status).toBe(400)
        expect((await patch({ HERETIX_API_URL: url })).status).toBe(400)
      }
      expect(fetchSpy).not.toHaveBeenCalled()
      expect(await stored("HERETIX_API_URL")).toBe("http://localhost:5000")

      // The same server under another path, and a key typed again.
      expect((await patch({ HERETIX_API_URL: "http://localhost:5000/api", HERETIX_API_KEY: "••••3456" })).status).toBe(200)
      expect((await test("http://127.0.0.1:5000", "typed-key")).status).toBe(200)
      expect((await patch({ HERETIX_API_URL: "http://127.0.0.1:5000", HERETIX_API_KEY: "typed-key" })).status).toBe(200)
      expect(await stored("HERETIX_API_KEY")).toBe("typed-key")
    } finally {
      fetchSpy.mockRestore()
    }
  })

  describe("with heretix-api's URL and key in the environment", () => {
    const ENV_URL = "http://localhost:5900"
    const testKey = async (url: string, apiKey: unknown) => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("{}", { status: 200 }))
      try {
        const res = await TEST_CONNECTION(new NextRequest("http://localhost/api/settings/test", { method: "POST", body: JSON.stringify({ url, apiKey }) }))
        const call = fetchSpy.mock.calls[0]
        return { status: res.status, url: call?.[0], key: (call?.[1]?.headers as Record<string, string> | undefined)?.["x-api-key"] }
      } finally {
        fetchSpy.mockRestore()
      }
    }
    beforeEach(() => {
      vi.stubEnv("HERETIX_API_URL", ENV_URL)
      vi.stubEnv("HERETIX_API_KEY", "env-key-123456")
    })
    afterEach(() => { vi.unstubAllEnvs() })

    it("takes an empty value in Settings as not set", async () => {
      await prisma.setting.createMany({ data: [{ key: "HERETIX_API_KEY", value: "" }, { key: "HERETIX_API_URL", value: "" }] })
      expect(await getHeretixApiKey()).toBe("env-key-123456")
      expect(await getHeretixApiUrl()).toBe(ENV_URL)
    })

    it("tells the page the URL in use and that there is a key, not the key", async () => {
      const body = await (await GET()).json()
      expect(body).toMatchObject({ HERETIX_API_URL: ENV_URL, HERETIX_API_KEY_IN_ENV: "true" })
      expect(JSON.stringify(body)).not.toContain("3456")
      await prisma.setting.create({ data: { key: "HERETIX_API_KEY", value: "stored-key-abcdef" } })
      expect((await (await GET()).json()).HERETIX_API_KEY_IN_ENV).toBeUndefined()
    })

    it("tests with the environment's values for empty fields", async () => {
      expect(await testKey(ENV_URL, "")).toMatchObject({ status: 200, key: "env-key-123456" })
      expect(await testKey("", "")).toMatchObject({ status: 200, url: `${ENV_URL}/api/v1/vulnerabilities/stats`, key: "env-key-123456" })
      expect(await testKey(ENV_URL, "typed")).toMatchObject({ status: 200, key: "typed" })
    })

    it("sends the environment's key to no other server, in one step or two", async () => {
      const other = "http://localhost:5901"
      for (const key of ["", undefined, "\u2022\u2022\u2022\u2022"]) {
        expect(await testKey(other, key)).toMatchObject({ status: 400, url: undefined })
        expect((await patch({ HERETIX_API_URL: other, HERETIX_API_KEY: key })).status).toBe(400)
      }
      // Another server with a key of its own, then that key cleared: the environment's would take its place.
      expect((await patch({ HERETIX_API_URL: other, HERETIX_API_KEY: "own-key" })).status).toBe(200)
      expect((await patch({ HERETIX_API_KEY: "" })).status).toBe(400)
      expect(await testKey(other, "")).toMatchObject({ status: 400, url: undefined })
      expect(await getHeretixApiKey()).toBe("own-key")
      // Nor does that key go to the environment's server; both back to the environment is fine.
      expect((await patch({ HERETIX_API_URL: "" })).status).toBe(400)
      expect((await patch({ HERETIX_API_URL: "", HERETIX_API_KEY: "" })).status).toBe(200)
      expect([await getHeretixApiUrl(), await getHeretixApiKey()]).toEqual([ENV_URL, "env-key-123456"])
    })

    it("lets a wrong URL saved over the environment's be put right without the key", async () => {
      await prisma.setting.createMany({ data: [{ key: "HERETIX_API_KEY", value: "" }, { key: "HERETIX_API_URL", value: "http://localhost:5000" }] })
      expect((await patch({ HERETIX_API_URL: ENV_URL })).status).toBe(200)
      await patch({ HERETIX_API_URL: "" })
      expect(await getHeretixApiUrl()).toBe(ENV_URL)
    })
  })

  it("answers a body over the limit with 413", async () => {
    const res = await patch({ AI_MODEL: "x".repeat(2 * 1024 * 1024) })
    expect(res.status).toBe(413)
  })
})

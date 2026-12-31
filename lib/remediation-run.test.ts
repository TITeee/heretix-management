import { describe, it, expect } from "vitest"
import { parseRunReport, runDetail, runSummary } from "./remediation-run"

const base = {
  schema: 1,
  hostname: "web-01",
  run: "1a2b3c4d-0000-1111-2222-333344445555",
  cliVersion: "0.13.0",
  result: "not-all-fixed",
  exitCode: 1,
  steps: [
    { sourcePackage: "openssl", status: "applied", result: "fixed", findings: { total: 3, kev: 1 } },
    { sourcePackage: "curl", status: "applied", result: "fixed", findings: { total: 1, kev: 0 } },
    { sourcePackage: "glibc", status: "failed", findings: { total: 2, kev: 0 } },
    { sourcePackage: "kernel", status: "applied", result: "updated", findings: { total: 5, kev: 0 } },
    { sourcePackage: "bash", status: "skipped", findings: { total: 1, kev: 0 } },
  ],
  alerts: { before: { open: 12, kev: 2 }, after: { open: 4, kev: 0 } },
  restart: { services: ["nginx.service", "sshd.service"], processes: [] },
  reboot: true,
}

function parse(body: unknown) {
  const r = parseRunReport(body)
  if ("error" in r) throw new Error(r.error)
  return r.report
}

describe("parseRunReport", () => {
  it("refuses what is not a report", () => {
    expect(parseRunReport(null)).toEqual({ error: "Body must be a JSON object" })
    expect(parseRunReport({ ...base, schema: 2 })).toEqual({ error: "schema must be 1" })
    expect(parseRunReport({ ...base, hostname: " " })).toEqual({ error: "hostname is required" })
    expect(parseRunReport({ ...base, steps: "x" })).toEqual({ error: "steps must be an array" })
    expect(parseRunReport({ ...base, steps: Array(1001).fill({}) })).toEqual({ error: "At most 1000 steps" })
  })

  it("keeps only plain names and words, so nothing odd reaches the audit log", () => {
    const r = parse({
      ...base,
      run: "x; rm -rf /",
      cliVersion: "<script>",
      result: "All Fixed!",
      steps: [{ sourcePackage: "a b", status: "applied\n", result: "fixed", findings: { total: -1, kev: 1.5 } }],
      restart: { services: ["nginx.service", "evil service"], processes: "sshd" },
      extra: "ignored",
    })
    expect(r).toMatchObject({ run: "", cliVersion: "", result: "" })
    expect(r.steps).toMatchObject([{ sourcePackage: "?", status: "", result: "fixed", findings: { total: 0, kev: 0 } }])
    expect(r.restart).toEqual({ services: ["nginx.service"], processes: [] })
    expect(r).not.toHaveProperty("extra")
  })

  it("does not fail on steps that are not objects, or on missing counts", () => {
    const r = parse({ ...base, steps: [null, "x", 3, { sourcePackage: "curl" }], alerts: {}, restart: null })
    expect(r.steps).toMatchObject([
      { sourcePackage: "?", status: "", result: "", findings: { total: 0, kev: 0 } },
      { sourcePackage: "?", status: "", result: "", findings: { total: 0, kev: 0 } },
      { sourcePackage: "?", status: "", result: "", findings: { total: 0, kev: 0 } },
      { sourcePackage: "curl", status: "", result: "", findings: { total: 0, kev: 0 } },
    ])
    expect(r.alerts).toEqual({ before: { open: 0, kev: 0 }, after: null })
    expect(r.restart).toEqual({ services: [], processes: [] })
  })

  it("keeps at most 200 service names", () => {
    const services = Array.from({ length: 250 }, (_, i) => `s${i}.service`)
    expect(parse({ ...base, restart: { services } }).restart.services).toHaveLength(200)
  })
})

describe("runDetail", () => {
  it("names what the repositories do not offer, apart from what was skipped", () => {
    const steps = [...base.steps, { sourcePackage: "podman", status: "skipped", notOffered: true, needs: "2" }]
    expect(runDetail(parse({ ...base, steps }))).toContain("1 failed (glibc), 1 not offered by the repositories (podman), 1 skipped;")
  })

  it("says what was fixed, failed and skipped, the findings before and after, and what to restart", () => {
    expect(runDetail(parse(base))).toBe(
      "2 fixed (openssl, curl), 1 updated (kernel), 1 failed (glibc), 1 skipped; findings 12 -> 4 (KEV 2 -> 0); " +
      "restart: nginx.service, sshd.service; reboot needed; result not-all-fixed, exit 1; " +
      "reported by heretix-cli 0.13.0, run 1a2b3c4d-0000-1111-2222-333344445555"
    )
  })

  it("says when nothing was applied, names processes to restart, and an unknown result", () => {
    const detail = runDetail(parse({
      ...base,
      result: undefined,
      exitCode: 0,
      steps: [{ sourcePackage: "bash", status: "skipped" }],
      restart: { services: [], processes: ["bash", "python3"] },
      reboot: false,
    }))
    expect(detail).toBe(
      "1 skipped; findings 12 -> 4 (KEV 2 -> 0); processes to restart: bash, python3; " +
      "result unknown, exit 0; reported by heretix-cli 0.13.0, run 1a2b3c4d-0000-1111-2222-333344445555"
    )
    expect(runDetail(parse({ ...base, steps: [] }))).toMatch(/^no update applied; /)
  })

  it("is at most 2000 characters", () => {
    // Ten names are shown, but a name has no length limit of its own.
    const steps = Array.from({ length: 10 }, (_, i) => ({ sourcePackage: `p${i}${"x".repeat(500)}`, status: "applied", result: "fixed" }))
    const detail = runDetail(parse({ ...base, steps }))
    expect(detail).toHaveLength(2000)
    expect(detail.startsWith("10 fixed (p0x")).toBe(true)
  })

  it("says when the findings after are not known, and shortens long lists", () => {
    const steps = Array.from({ length: 12 }, (_, i) => ({ sourcePackage: `p${i}`, status: "applied", result: "fixed" }))
    const detail = runDetail(parse({ ...base, steps, alerts: { before: { open: 3, kev: 0 } }, restart: {}, reboot: false }))
    expect(detail).toBe(
      "12 fixed (p0, p1, p2, p3, p4, p5, p6, p7, p8, p9, +2 more); findings 3 before (KEV 0), after not known; " +
      "result not-all-fixed, exit 1; reported by heretix-cli 0.13.0, run 1a2b3c4d-0000-1111-2222-333344445555"
    )
  })
})

describe("runSummary", () => {
  it("names what was fixed, updated and failed, and says that something did", () => {
    expect(runSummary(parse(base))).toEqual({ summary: "2 fixed (openssl, curl), 1 updated (kernel), 1 failed (glibc)", failed: true })
  })

  it("is not a failure when all was fixed or updated, and is one when a fix was not reached", () => {
    expect(runSummary(parse({ ...base, steps: [base.steps[0], base.steps[3]] }))).toEqual({ summary: "1 fixed (openssl), 1 updated (kernel)", failed: false })
    expect(runSummary(parse({ ...base, steps: [{ sourcePackage: "curl", status: "applied", result: "not-fixed" }] }))).toEqual({ summary: "1 not fixed (curl)", failed: true })
  })

  it("is null when nothing was tried", () => {
    expect(runSummary(parse({ ...base, steps: [base.steps[4]] }))).toBeNull()
    expect(runSummary(parse({ ...base, steps: [] }))).toBeNull()
  })

  it("is at most 1000 characters", () => {
    expect(runSummary(parse({ ...base, steps: [{ sourcePackage: "x".repeat(5000), status: "failed" }] }))?.summary).toHaveLength(1000)
  })
})

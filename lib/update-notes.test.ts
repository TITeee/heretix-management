import { describe, it, expect } from "vitest"
import { parseRunReport } from "./remediation-run"
import { noteFor, notesFromReport } from "./update-notes"

const NOW = new Date("2026-12-31T02:10:00Z")
const DAY = 24 * 60 * 60 * 1000
const report = (steps: object[], over: object = {}) => {
  const r = parseRunReport({ schema: 1, hostname: "web-01", repositoriesAsked: true, checkOnly: true, steps, ...over })
  if ("error" in r) throw new Error(r.error)
  return r.report
}
const behind = { sourcePackage: "podman", status: "skipped", notOffered: true, newest: "4.9.4-12.el8", needs: "4.9.4-20.el8" }
const action = (target: string, version: string) => ({ kind: "os_update" as const, target, upgradeTo: [{ package: target, from: "1", version }] })

describe("notesFromReport", () => {
  it("keeps what is not offered, failed or below the fix, and nothing of the rest", () => {
    const notes = notesFromReport(report([
      behind,
      { sourcePackage: "glibc", status: "failed", needs: "2" },
      { sourcePackage: "curl", status: "applied", result: "not-fixed", needs: "8" },
      { sourcePackage: "openssl", status: "applied", result: "fixed", needs: "3" },
      { sourcePackage: "bash", status: "skipped", needs: "5" },
    ]), null, NOW)!.notes
    expect(notes.map((n) => [n.sourcePackage, n.kind])).toEqual([["podman", "not-offered"], ["glibc", "failed"], ["curl", "not-fixed"]])
  })

  it("remembers since when, as long as the same version is waited for", () => {
    const first = notesFromReport(report([behind]), null, new Date(NOW.getTime() - 3 * DAY))
    const since = first!.notes[0].since
    expect(notesFromReport(report([{ ...behind, newest: "4.9.4-13.el8" }]), first, NOW)).toMatchObject({ at: NOW.toISOString(), notes: [{ since, newest: "4.9.4-13.el8" }] })
    expect(notesFromReport(report([{ ...behind, needs: "4.9.4-21.el8" }]), first, NOW)!.notes[0].since).toBe(NOW.toISOString())
    expect(notesFromReport(report([]), first, NOW)!.notes).toEqual([])
  })

  it("says nothing when the repositories did not answer, or from a heretix-cli that does not say", () => {
    expect(notesFromReport(report([behind], { repositoriesAsked: undefined }), null, NOW)).toBeNull()
  })

  it("takes versions only, from a report anyone with the token can write", () => {
    const forged = report([
      { ...behind, newest: "see https://evil.example/fix" },
      { ...behind, sourcePackage: "curl", needs: "<b>1</b>" },
      { ...behind, sourcePackage: "<img src=x>" },
    ])
    expect(notesFromReport(forged, { at: 1, notes: "x" }, NOW)!.notes).toMatchObject([{ sourcePackage: "podman", newest: "" }])
  })
})

describe("noteFor", () => {
  const stored = notesFromReport(report([behind]), null, NOW)
  it("belongs to the OS update that asks for the same version", () => {
    expect(noteFor(action("podman", "4.9.4-20.el8"), stored, NOW)).toMatchObject({ kind: "not-offered", newest: "4.9.4-12.el8", at: NOW.toISOString() })
    expect(noteFor(action("podman", "4.9.4-21.el8"), stored, NOW)).toBeNull()
    expect(noteFor(action("buildah", "4.9.4-20.el8"), stored, NOW)).toBeNull()
    expect(noteFor({ ...action("podman", "4.9.4-20.el8"), kind: "direct_upgrade" }, stored, NOW)).toBeNull()
    expect(noteFor(action("podman", "4.9.4-20.el8"), null, NOW)).toBeNull()
  })
  it("is dropped after a week without a report", () => {
    expect(noteFor(action("podman", "4.9.4-20.el8"), stored, new Date(NOW.getTime() + 7 * DAY))).not.toBeNull()
    expect(noteFor(action("podman", "4.9.4-20.el8"), stored, new Date(NOW.getTime() + 7 * DAY + 1))).toBeNull()
  })
})

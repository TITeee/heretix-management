import { describe, it, expect, beforeEach, afterAll } from "vitest"
import { prisma } from "@/lib/db"
import { resetDb } from "@/lib/test-utils/db"
import { listAlertPage } from "@/lib/alerts/query"
import { parseAlertQuery } from "@/lib/alerts/query-params"

// The Alerts list's Team filter: a team's assets, and "none" for the assets nobody owns.
describe("the Alerts list's team filter", () => {
  beforeEach(async () => {
    await resetDb()
    const web = await prisma.team.create({ data: { name: "Web" } })
    const db = await prisma.team.create({ data: { name: "DB" } })
    const make = async (name: string, teamId: string | null) => {
      const asset = await prisma.asset.create({ data: { name, hostname: name, osId: "u", osVersionId: "1", osName: "u", teamId } })
      await prisma.alert.create({
        data: { assetId: asset.id, packageName: name, packageVersion: "1", ecosystem: "npm", externalId: `CVE-${name}`, sources: ["osv"] },
      })
    }
    await make("web1", web.id)
    await make("db1", db.id)
    await make("loose", null)
  })

  afterAll(async () => {
    await prisma.$disconnect()
  })

  const names = async (params: Record<string, string>) =>
    (await listAlertPage(parseAlertQuery({ status: "", ...params }))).rows.map((r) => r.packageName).sort()

  it("lists a team's alerts, several teams, and the assets with no team", async () => {
    const [web, db] = await Promise.all([
      prisma.team.findUniqueOrThrow({ where: { name: "Web" } }),
      prisma.team.findUniqueOrThrow({ where: { name: "DB" } }),
    ])
    expect(await names({})).toEqual(["db1", "loose", "web1"])
    expect(await names({ team: web.id })).toEqual(["web1"])
    expect(await names({ team: `${web.id},${db.id}` })).toEqual(["db1", "web1"])
    expect(await names({ team: "none" })).toEqual(["loose"])
    expect(await names({ team: `${db.id},none` })).toEqual(["db1", "loose"])
  })
})

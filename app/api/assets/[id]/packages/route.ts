import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { requireAssetWriter } from "@/lib/team-access"
import { withApiErrorHandling } from "@/lib/api-handler"
import { readJsonBody } from "@/lib/request-body"
import { demoModeBlocked } from "@/lib/demo-mode"

export const POST = withApiErrorHandling("assets.packages.create", async (
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const blocked = demoModeBlocked()
  if (blocked) return blocked
  const { id } = await params
  const gate = await requireAssetWriter("assets.packages.create", [id])
  if ("response" in gate) return gate.response
  const { session } = gate

  const asset = await prisma.asset.findUnique({ where: { id } })
  if (!asset) return NextResponse.json({ error: "Not found" }, { status: 404 })

  const { name, version, rawVersion, ecosystem, source, location, cpe } = await readJsonBody(req)
  if (!name || !version) {
    return NextResponse.json({ error: "name and version are required" }, { status: 400 })
  }

  const pkg = await prisma.package.create({
    data: {
      assetId: id,
      name,
      version,
      rawVersion: rawVersion ?? version,
      ecosystem,
      source: source ?? "manual",
      location: location ?? null,
      cpe: cpe ?? null,
      deps: [],
    },
  })

  await prisma.packageHistory.create({
    data: {
      assetId: id,
      packageName: name,
      ecosystem,
      action: "added",
      newVersion: version,
    },
  })

  return NextResponse.json(pkg, { status: 201 })
})

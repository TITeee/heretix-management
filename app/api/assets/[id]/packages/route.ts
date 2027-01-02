import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { withApiErrorHandling } from "@/lib/api-handler"
import { readJsonBody } from "@/lib/request-body"
import { demoModeBlocked } from "@/lib/demo-mode"
import { queueScanAfterImport } from "@/lib/scan-after-import"

export const POST = withApiErrorHandling("assets.packages.create", async (
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const blocked = demoModeBlocked()
  if (blocked) return blocked
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const { id } = await params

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

  const scan = await queueScanAfterImport(asset, { userId: session.user.id, userEmail: session.user.email }, "adding a package")
  return NextResponse.json({ ...pkg, scan }, { status: 201 })
})

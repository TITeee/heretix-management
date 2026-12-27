import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { withApiErrorHandling } from "@/lib/api-handler"
import { readJsonBody, stringList } from "@/lib/request-body"
import { INTERNET_FACING_TAG } from "@/lib/default-tags"
import { syncDueDates } from "@/lib/sla-dates"

export const POST = withApiErrorHandling("tags.assets.update", async (
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const { id: tagId } = await params
  const body = await readJsonBody(req)
  // assetIds is the tag page's multi-select; a single assetId is still accepted.
  const assetIds = stringList(body.assetIds ?? (body.assetId === undefined ? undefined : [body.assetId]))
  if (!assetIds) {
    return NextResponse.json({ error: "assetIds must be a non-empty array of asset ids" }, { status: 400 })
  }

  if (body.action !== "add" && body.action !== "remove") {
    return NextResponse.json({ error: "action must be add or remove" }, { status: 400 })
  }
  const tag = await prisma.tag.findUnique({ where: { id: tagId }, select: { type: true, name: true } })
  if (!tag) return NextResponse.json({ error: "Tag not found" }, { status: 404 })
  if (tag.type !== "asset") return NextResponse.json({ error: "This is a package tag: assets can only go under an asset tag" }, { status: 400 })
  if (body.action === "add") {
    // An id that is no asset would break the whole request with a foreign key error: say so, change nothing.
    const found = await prisma.asset.count({ where: { id: { in: [...new Set(assetIds)] } } })
    if (found !== new Set(assetIds).size) return NextResponse.json({ error: "assetIds must be existing assets" }, { status: 400 })
  }

  if (body.action === "add") {
    await prisma.assetTag.createMany({
      data: assetIds.map((assetId) => ({ tagId, assetId })),
      skipDuplicates: true,
    })
  } else if (body.action === "remove") {
    await prisma.assetTag.deleteMany({ where: { tagId, assetId: { in: assetIds } } })
  }

  // BOD 26-04 due dates depend on whether the asset is exposed.
  if (tag.name === INTERNET_FACING_TAG) await syncDueDates({ assetIds })

  return new NextResponse(null, { status: 204 })
})

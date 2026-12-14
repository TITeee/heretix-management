import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { requireWriter } from "@/lib/write-auth"
import { withApiErrorHandling } from "@/lib/api-handler"
import { readJsonBody } from "@/lib/request-body"

export const GET = withApiErrorHandling("tags.list", async () => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const tags = await prisma.tag.findMany({
    orderBy: { createdAt: "desc" },
    include: {
      _count: { select: { assetTags: true, packageTags: true } },
    },
  })
  return NextResponse.json(tags)
})

export const POST = withApiErrorHandling("tags.create", async (req: NextRequest) => {
  const gate = await requireWriter("tags.create")
  if ("response" in gate) return gate.response
  const { session } = gate

  const { name, type, color, description } = await readJsonBody(req)
  if (!name || !type) return NextResponse.json({ error: "name and type are required" }, { status: 400 })
  if (type !== "asset" && type !== "package") return NextResponse.json({ error: "type must be asset or package" }, { status: 400 })

  try {
    const tag = await prisma.tag.create({ data: { name, type, color: color ?? null, description: description ?? null } })
    return NextResponse.json(tag, { status: 201 })
  } catch {
    return NextResponse.json({ error: "Tag name already exists" }, { status: 409 })
  }
})

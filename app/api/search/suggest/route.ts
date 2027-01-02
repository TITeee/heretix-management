import { NextRequest, NextResponse } from "next/server"
import { auth } from "@/lib/auth"
import { isApiUnavailable, suggestPackages } from "@/lib/heretix-api"

export async function GET(req: NextRequest) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const { searchParams } = new URL(req.url)
  const q = searchParams.get("q")?.trim()
  if (!q) return NextResponse.json({ suggestions: [], details: [] })

  try {
    const details = await suggestPackages({
      q,
      ecosystem: searchParams.get("ecosystem") ?? undefined,
    })
    return NextResponse.json({ suggestions: details.map((d) => d.name), details })
  } catch (err) {
    // Suggestions are a convenience, so this is no error; but an empty list alone would read as
    // "no such name". Only that it failed is said, not the error, which any user would see.
    return NextResponse.json({ suggestions: [], details: [], unavailable: isApiUnavailable(err) })
  }
}

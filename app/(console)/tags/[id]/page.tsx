import { TagDetailClient } from "./tag-detail-client"
import { readCountUnit } from "@/lib/count-unit-server"

export default async function TagDetailPage({
  params,
}: {
  params: Promise<{ id: string }>
}) {
  const { id } = await params
  return <TagDetailClient id={id} initialUnit={await readCountUnit()} />
}

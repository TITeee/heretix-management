import { UsersRound } from "lucide-react"
import { Badge } from "@/components/ui/badge"

/** A team's name as a badge, with the icon the sidebar's Teams entry uses. */
export function TeamBadge({ name }: { name: string }) {
  return (
    <Badge variant="outline" className="gap-1 font-normal">
      <UsersRound className="h-3 w-3 shrink-0" />
      {name}
    </Badge>
  )
}

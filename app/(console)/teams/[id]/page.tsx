import { auth } from "@/lib/auth"
import { prisma } from "@/lib/db"
import { notFound, redirect } from "next/navigation"
import { TeamDetailClient } from "./team-detail-client"

export default async function TeamPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await auth()
  if (!session) redirect("/login")
  if (session.user.role !== "admin") redirect("/")

  const { id } = await params
  const team = await prisma.team.findUnique({
    where: { id },
    select: {
      id: true, name: true, description: true,
      members: { select: { user: { select: { id: true, email: true, name: true } } } },
    },
  })
  if (!team) notFound()

  return (
    <TeamDetailClient
      team={{
        id: team.id,
        name: team.name,
        description: team.description,
        members: team.members.map((m) => m.user).sort((a, b) => a.email.localeCompare(b.email)),
      }}
    />
  )
}

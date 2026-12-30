import { prisma } from "@/lib/db"
import type { HostKind, ScheduleState } from "@/lib/host-schedule"
import { restartState, type RestartPackage, type RestartState } from "@/lib/host-restart"

/** The restart state of every asset given, reading only the packages that decide it. */
export async function restartStates(assets: (HostKind & { id: string; schedule: ScheduleState })[]): Promise<Map<string, RestartState | null>> {
  const [rows, facts] = await Promise.all([
    prisma.package.findMany({
      where: { OR: [{ needsRestart: true }, { name: { in: ["kernel", "kernel-core"] } }, { name: { startsWith: "linux-image-" } }] },
      select: { assetId: true, name: true, version: true, ecosystem: true, inUse: true, needsRestart: true, restartNeededBy: true },
    }),
    prisma.package.findMany({ where: { inUse: { not: null } }, distinct: ["assetId"], select: { assetId: true } }),
  ])
  const byAsset = new Map<string, RestartPackage[]>()
  for (const { assetId, ...p } of rows) {
    const list = byAsset.get(assetId)
    if (list) list.push(p)
    else byAsset.set(assetId, [p])
  }
  const known = new Set(facts.map((f) => f.assetId))
  return new Map(assets.map((a) => [a.id, restartState(a, byAsset.get(a.id) ?? [], { stopped: a.schedule === "stopped", known: known.has(a.id) })]))
}

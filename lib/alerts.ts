import type { Prisma } from "@prisma/client"
import { prisma } from "@/lib/db"
import { osReleaseSuccessors, type DiffPackage } from "@/lib/package-diff"

export type PackageIdentity = {
  assetId: string
  name: string
  version: string
  ecosystem: string
}

/**
 * Moves the open alerts of a package onto its new identity.
 *
 * An alert is keyed on the package it was raised against, so changing that package —
 * by editing it or by re-importing an inventory that upgraded it — would otherwise
 * strand its alerts on an identity that is no longer installed. Carrying the rows over
 * keeps one alert per finding: the ones that still apply are recognised by the next
 * scan and keep their status, assignee, comments and SLA due date, and the ones that
 * are genuinely fixed are closed by that scan's reconciliation rather than by the edit.
 *
 * Nothing here decides whether a finding still applies. Comparing version strings to
 * answer that would mean guessing, and a wrong guess silently hides a real finding —
 * only heretix-api can tell whether a version is affected.
 *
 * Returns the number of alerts moved.
 */
export async function carryForwardAlerts(
  from: PackageIdentity,
  to: PackageIdentity
): Promise<number> {
  // Alerts are matched on name + version, the same way the scan matches them;
  // ecosystem is left out because heretix-api may report a different one.
  const carried = await prisma.alert.findMany({
    where: {
      assetId: from.assetId,
      packageName: from.name,
      packageVersion: from.version,
      status: { in: ["open", "in_progress"] },
    },
    select: { id: true, externalId: true },
  })
  if (carried.length === 0) return 0

  // A row already sitting on the new identity describes the same finding at the
  // version the package now has, so it gives way to the row that carries the
  // investigation history. Without this the alert key would collide.
  await prisma.alert.deleteMany({
    where: {
      assetId: to.assetId,
      packageName: to.name,
      packageVersion: to.version,
      externalId: { in: carried.map((a) => a.externalId) },
      id: { notIn: carried.map((a) => a.id) },
    },
  })

  await prisma.alert.updateMany({
    where: { id: { in: carried.map((a) => a.id) } },
    data: { packageName: to.name, packageVersion: to.version, ecosystem: to.ecosystem },
  })
  await prisma.alertEvent.createMany({
    data: carried.map((a) => ({
      alertId: a.id,
      type: "package_changed",
      data: { from: `${from.name}@${from.version}`, to: `${to.name}@${to.version}` },
    })),
  })

  return carried.length
}

/**
 * Moves the open alerts of an asset whose OS was upgraded to another release onto the
 * packages of the new one (see osReleaseSuccessors), for the next scan to decide which
 * still apply. `previous` is the inventory before this import.
 *
 * It starts from the alerts and not from what this import removed, so it also picks up the
 * ones an earlier import left behind on a release that is long gone.
 */
export async function carryAlertsAcrossOsUpgrade(
  assetId: string,
  previous: DiffPackage[],
  incoming: DiffPackage[]
): Promise<number> {
  const successorOf = osReleaseSuccessors(incoming)
  const id = (p: { name: string; version: string }) => JSON.stringify([p.name, p.version])
  // A package added by hand is not in an SBOM, and an import leaves it in the inventory.
  const manual = await prisma.package.findMany({ where: { assetId, source: "manual" }, select: { name: true, version: true } })
  const installed = new Set([...incoming, ...manual].map(id))
  const replaced = new Set(previous.filter((p) => successorOf(p)).map(id))

  const alerted = await prisma.alert.groupBy({
    by: ["packageName", "packageVersion", "ecosystem"],
    where: { assetId, status: { in: ["open", "in_progress"] } },
  })
  let moved = 0
  for (const a of alerted) {
    const old = { name: a.packageName, version: a.packageVersion, ecosystem: a.ecosystem }
    // heretix-api may name another ecosystem on an alert than the package has, so an alert of
    // an installed package is left alone unless this import is what replaced the package.
    if (installed.has(id(old)) && !replaced.has(id(old))) continue
    const next = successorOf(old)
    if (!next) continue

    // An alert left behind by an earlier import may have been raised again on the new release
    // and been decided there since. That decision stands, and the old open one gives way.
    const decided = await prisma.alert.findMany({
      where: { assetId, packageName: next.name, packageVersion: next.version, status: { not: "open" } },
      select: { externalId: true },
    })
    if (decided.length > 0 && id(old) !== id(next)) {
      await prisma.alert.deleteMany({
        where: {
          assetId, packageName: old.name, packageVersion: old.version, status: "open",
          externalId: { in: decided.map((d) => d.externalId) },
        },
      })
    }
    moved += await carryForwardAlerts(
      { assetId, ...old },
      { assetId, name: next.name, version: next.version, ecosystem: next.ecosystem }
    )
  }
  return moved
}

/**
 * Changes the status of alerts for a scan, but only of those that still are as the scan read
 * them: a scan takes minutes, and what a person decided about an alert meanwhile stands.
 * `where` is that state. The event of each change is saved with it, in one transaction.
 *
 * Returns the ids that changed.
 */
export async function changeStatusIfUnchanged(
  ids: string[],
  where: Prisma.AlertWhereInput & { status: string },
  data: Prisma.AlertUpdateManyMutationInput,
  event: (alertId: string) => { data: Prisma.InputJsonObject; createdAt?: Date },
): Promise<string[]> {
  if (ids.length === 0) return []
  return prisma.$transaction(async (tx) => {
    const changed = await tx.alert.updateManyAndReturn({ where: { ...where, id: { in: ids } }, data, select: { id: true } })
    if (changed.length > 0) {
      await tx.alertEvent.createMany({
        data: changed.map(({ id }) => ({ alertId: id, type: "status_changed", ...event(id) })),
      })
    }
    return changed.map(({ id }) => id)
  })
}

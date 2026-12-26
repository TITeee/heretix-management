import { prisma } from "@/lib/db"
import { getVulnerabilityById } from "@/lib/heretix-api"
import { isMicrosoftProduct, isWindowsServer, kbsOf, type MicrosoftUpdate } from "@/lib/microsoft-updates"
import type { RemediationAction } from "@/lib/remediation"

/**
 * How many findings at the target build are asked about. A Windows Server build is one KB. The same
 * .NET Framework 3.5 build can come in different KBs, and each CVE names one of them.
 */
const READ_LIMIT = 10

type Target = Pick<RemediationAction, "kind" | "upgradeTo">

/** The KB of each Microsoft product update among these groups, read from heretix-api. */
export async function loadMicrosoftUpdates(assetId: string, groups: Target[]): Promise<MicrosoftUpdate[]> {
  const targets = new Map<string, { product: string; version: string }>()
  for (const g of groups) {
    if (g.kind !== "product_update") continue
    for (const u of g.upgradeTo) {
      if (isMicrosoftProduct(u.package)) targets.set(`${u.package}\u0000${u.version}`, { product: u.package, version: u.version })
    }
  }
  return Promise.all([...targets.values()].map((t) => readUpdate(assetId, t.product, t.version)))
}

async function readUpdate(assetId: string, product: string, version: string): Promise<MicrosoftUpdate> {
  const alerts = await prisma.alert.findMany({
    where: { assetId, packageName: product, fixedVersion: version, status: { in: ["open", "in_progress", "ignored"] } },
    select: { externalId: true },
    distinct: ["externalId"],
    orderBy: { externalId: "desc" },
    take: isWindowsServer(product) ? 1 : READ_LIMIT,
  })
  const results = await Promise.allSettled(alerts.map((a) => getVulnerabilityById(a.externalId, { waitOnRateLimit: true })))
  const kbs = new Set(results.flatMap((r) => (r.status === "fulfilled" ? kbsOf(r.value, product, version) : [])))
  return {
    product, version,
    kbs: [...kbs].sort((a, b) => Number(a) - Number(b)),
    failed: results.some((r) => r.status === "rejected"),
  }
}

import { prisma } from "@/lib/db"
import { logger } from "@/lib/logger"
import { notifySlackSilentHosts, notifySlackTokensExpiring } from "@/lib/slack"

/**
 * What nobody would notice by themselves once hosts report every night (heretix-cli schedule): a
 * host that has stopped, and an access token about to expire, which stops them all. Checked every
 * hour, each announced once on Slack. Only what Slack took counts as announced: with Slack off, or
 * a message it refused, the next check that can send it does.
 */
const HOUR = 60 * 60 * 1000
const DAY = 24 * HOUR

/** Two nights, and the up to 30 minutes by which heretix-cli puts a run off, with room to finish. */
export const SILENT_AFTER_MS = 50 * HOUR
/**
 * How long heretix-management must have been up before a host counts as silent: while it was down
 * no host could report, and each needs its night to do so again.
 */
export const GRACE_AFTER_DOWNTIME_MS = 26 * HOUR
/** A longer gap between two of the hourly checks means that heretix-management was down. */
const DOWN_AFTER_MS = 3 * HOUR
export const TOKEN_NOTICE_MS = 14 * DAY

export const HOST_WATCH_KEY = "HOST_WATCH_STATE"

/** Since when heretix-management has been up, by the times of its own checks; null when they do not say. */
async function upSince(now: Date): Promise<Date | null> {
  const row = await prisma.setting.findUnique({ where: { key: HOST_WATCH_KEY } })
  try {
    const kept = JSON.parse(row?.value ?? "") as { upSince: string; checkedAt: string }
    const gap = now.getTime() - Date.parse(kept.checkedAt)
    if (gap >= 0 && gap <= DOWN_AFTER_MS && !Number.isNaN(Date.parse(kept.upSince))) return new Date(kept.upSince)
  } catch { /* the first check, or a value that is not ours */ }
  return null
}

/**
 * A scheduled host that last reported before this has gone silent; null when none can be judged,
 * because heretix-management has not been up for long enough.
 */
export async function silentBefore(now: Date = new Date()): Promise<Date | null> {
  const since = await upSince(now)
  return since && now.getTime() - since.getTime() >= GRACE_AFTER_DOWNTIME_MS ? new Date(now.getTime() - SILENT_AFTER_MS) : null
}

async function recordCheck(now: Date): Promise<void> {
  const since = (await upSince(now)) ?? now
  const value = JSON.stringify({ upSince: since.toISOString(), checkedAt: now.toISOString() })
  await prisma.setting.upsert({ where: { key: HOST_WATCH_KEY }, create: { key: HOST_WATCH_KEY, value }, update: { value } })
}

export async function checkSilentHosts(now: Date = new Date()): Promise<void> {
  await recordCheck(now)
  const before = await silentBefore(now)
  if (!before) return
  const silent = { scheduledSeenAt: { lt: before }, silentNotifiedAt: null }
  const hosts = await prisma.asset.findMany({
    where: silent,
    select: { id: true, name: true, hostname: true, scheduledSeenAt: true, assetTags: { select: { tagId: true } } },
    orderBy: { scheduledSeenAt: "asc" },
  })
  if (hosts.length === 0) return
  const announced = await notifySlackSilentHosts(
    hosts.map((h) => ({ id: h.id, name: h.name, hostname: h.hostname, lastReport: h.scheduledSeenAt!, tagIds: h.assetTags.map((t) => t.tagId) })),
  )
  // Not one that reported while the message was on its way.
  if (announced.length > 0) await prisma.asset.updateMany({ where: { ...silent, id: { in: announced } }, data: { silentNotifiedAt: now } })
}

/** Tokens that lasted no longer than the notice itself are left out: their end was in view when they were made. */
export async function checkExpiringTokens(now: Date = new Date()): Promise<void> {
  const rows = await prisma.apiToken.findMany({
    where: { revokedAt: null, expiryNotifiedAt: null, expiresAt: { gt: now, lte: new Date(now.getTime() + TOKEN_NOTICE_MS) } },
    select: { id: true, name: true, scopes: true, createdAt: true, expiresAt: true, lastUsedAt: true },
    orderBy: { expiresAt: "asc" },
  })
  const tokens = rows.filter((t) => t.expiresAt.getTime() - t.createdAt.getTime() > TOKEN_NOTICE_MS + DAY)
  if (tokens.length === 0) return
  if (await notifySlackTokensExpiring(tokens, now)) {
    await prisma.apiToken.updateMany({ where: { id: { in: tokens.map((t) => t.id) } }, data: { expiryNotifiedAt: now } })
  }
}

/** Both checks; one that fails is logged and does not keep the other from running. */
export async function runHostWatch(now: Date = new Date()): Promise<void> {
  for (const [name, check] of [["silent hosts", checkSilentHosts], ["expiring tokens", checkExpiringTokens]] as const) {
    await check(now).catch((err) => {
      logger.warn("host watch: a check failed", { check: name, error: err instanceof Error ? err.message : String(err) })
    })
  }
}

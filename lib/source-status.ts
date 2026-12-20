import { prisma } from "@/lib/db"
import { getSourceStatus, type SourceStatus } from "@/lib/heretix-api"
import { logger } from "@/lib/logger"
import { notifySlackSourceChanges } from "@/lib/slack"

/**
 * Whether heretix-api's data sources are up to date (its GET /api/v1/sources/status),
 * checked on a schedule. The last answer is kept so the dashboard can show it, and the
 * sources already announced on Slack, so that each problem is announced once and its
 * end once.
 *
 * A source is announced when it has had no completed run for its stale limit, or has
 * failed twice in a row: one failure is often a passing 503 or rate limit, and the next
 * run fixes it. The dashboard shows every failure at once.
 */
export const SOURCE_STATUS_KEY = "HERETIX_API_SOURCE_STATUS"

export type StoredSourceStatus = {
  checkedAt: string
  /** null when the check could not get an answer; see `unsupported` and `error`. */
  sources: SourceStatus[] | null
  /** heretix-api is older than 0.11.0 and does not say. */
  unsupported?: boolean
  error?: string
  /**
   * The sources announced as failing and not yet as recovered. Only what Slack took: with
   * Slack off, or a message it refused, the problems are announced by the next check that
   * can send them.
   */
  notified: string[]
}

export function isAnnounced(s: SourceStatus): boolean {
  return s.state === "stale" || (s.state === "failed" && s.consecutiveFailures >= 2)
}

/** Which sources start or stop being a problem, given the ones already announced. */
export function sourceChanges(previouslyNotified: string[], sources: SourceStatus[]) {
  const before = new Set(previouslyNotified)
  const now = sources.filter(isAnnounced)
  const listed = new Set(sources.map((s) => s.source))
  const nowIds = new Set(now.map((s) => s.source))
  return {
    failing: now.filter((s) => !before.has(s.source)),
    // A source switched off is no longer listed; that is not a recovery to announce.
    recovered: sources.filter((s) => before.has(s.source) && !nowIds.has(s.source)),
    notified: [...nowIds].filter((id) => listed.has(id)),
  }
}

export async function getStoredSourceStatus(): Promise<StoredSourceStatus | null> {
  const row = await prisma.setting.findUnique({ where: { key: SOURCE_STATUS_KEY } })
  if (!row) return null
  try {
    return JSON.parse(row.value) as StoredSourceStatus
  } catch {
    return null
  }
}

/**
 * When each heretix-api source last completed a run, for a scan to tell whether an alert it
 * no longer sees has had its data read again since. Asked now; when heretix-api cannot be
 * asked, the last check's answer is used. null when neither says (a heretix-api before
 * 0.11.0, or no check yet): the scan then decides as it did before.
 */
export async function sourceLastSuccess(): Promise<Map<string, Date | null> | null> {
  let sources: SourceStatus[] | null
  try {
    sources = await getSourceStatus()
  } catch (err) {
    logger.warn("source status: heretix-api could not be asked for a scan; using the last check", {
      error: err instanceof Error ? err.message : String(err),
    })
    sources = (await getStoredSourceStatus())?.sources ?? null
  }
  if (!sources) return null
  return new Map(sources.map((s) => [s.source, s.lastSuccessAt ? new Date(s.lastSuccessAt) : null]))
}

async function store(status: StoredSourceStatus): Promise<void> {
  const value = JSON.stringify(status)
  await prisma.setting.upsert({ where: { key: SOURCE_STATUS_KEY }, create: { key: SOURCE_STATUS_KEY, value }, update: { value } })
}

/**
 * Asks heretix-api, keeps the answer and announces what changed. When heretix-api cannot
 * be reached nothing is announced here (the scans that fail say so) and the sources
 * announced before stay announced.
 */
export async function checkSourceStatus(now: Date = new Date()): Promise<StoredSourceStatus> {
  const previous = await getStoredSourceStatus()
  const notified = previous?.notified ?? []
  let status: StoredSourceStatus
  try {
    const sources = await getSourceStatus()
    if (sources === null) {
      status = { checkedAt: now.toISOString(), sources: null, unsupported: true, notified: [] }
    } else {
      const changes = sourceChanges(notified, sources)
      let sent = true
      if (changes.failing.length > 0 || changes.recovered.length > 0) {
        sent = await notifySlackSourceChanges(changes).catch((err) => {
          logger.warn("source status: Slack notification failed", { error: err instanceof Error ? err.message : String(err) })
          return false
        })
      }
      // A source switched off since is dropped either way.
      const listed = new Set(sources.map((s) => s.source))
      status = { checkedAt: now.toISOString(), sources, notified: sent ? changes.notified : notified.filter((id) => listed.has(id)) }
    }
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err)
    logger.warn("source status: heretix-api could not be asked", { error })
    status = { checkedAt: now.toISOString(), sources: previous?.sources ?? null, error, notified }
  }
  await store(status)
  return status
}

/**
 * Scans take turns. Each one holds about 1.2 to 1.5 GB at its peak (a host with tens of
 * thousands of new alerts) and one of heretix-api's batch-search slots, of which it has two
 * for every client. Scans started together (twenty CI uploads with ?scan=true, Run Scan on a
 * few assets, the scheduled scan) used to run side by side: heretix-api answered most of them
 * 429, the waiting ones retried together into its per-minute limit, and 12 of 20 failed. In
 * turn, they all succeed, and the other slot stays free for heretix-cli.
 *
 * One asset is never scanned twice at once, whatever the limit: both scans would find the
 * same new alerts, and the second to save them would fail.
 */
import { logger } from "@/lib/logger"

export function scanConcurrency(env: string | undefined = process.env.SCAN_CONCURRENCY): number {
  const n = Number(env)
  return env !== undefined && env.trim() !== "" && Number.isInteger(n) && n >= 1 ? n : 1
}

export type Limiter = {
  /** Tasks with the same key never run side by side. */
  run<T>(task: () => Promise<T>, key?: string): Promise<T>
  /** Whether a task with this key waits its turn or runs. With one running and one waiting: "waiting". */
  stateOf(key: string): "waiting" | "running" | null
  readonly running: number
  readonly waiting: number
}

/**
 * At most `limit` tasks at once; the rest wait their turn, first come first served. One whose
 * key is running is passed over until that one ends.
 */
export function createLimiter(limit: number, onWait?: (waiting: number) => void): Limiter {
  let running = 0
  const runningKeys = new Set<string>()
  const queue: { key?: string; start: () => void }[] = []
  const next = () => {
    while (running < limit) {
      const i = queue.findIndex((w) => w.key === undefined || !runningKeys.has(w.key))
      if (i < 0) return
      const [waiting] = queue.splice(i, 1)
      running++
      if (waiting.key !== undefined) runningKeys.add(waiting.key)
      waiting.start()
    }
  }
  return {
    get running() { return running },
    get waiting() { return queue.length },
    stateOf(key) {
      if (queue.some((w) => w.key === key)) return "waiting"
      return runningKeys.has(key) ? "running" : null
    },
    run<T>(task: () => Promise<T>, key?: string): Promise<T> {
      return new Promise<T>((resolve, reject) => {
        const entry = {
          key,
          start: () => {
            task().then(resolve, reject).finally(() => {
              running--
              if (key !== undefined) runningKeys.delete(key)
              next()
            })
          },
        }
        queue.push(entry)
        next()
        if (queue.includes(entry)) onWait?.(queue.length)
      })
    },
  }
}

const KEY = Symbol.for("heretix.scanQueue")

/**
 * The one queue of the process. It lives on globalThis, as runScanAll's state does
 * (lib/scan-all-run.ts): Next.js loads the scheduler and the API routes as separate module
 * copies, and a module variable gave each its own queue, so a scheduled scan and an upload
 * with ?scan=true ran side by side.
 */
export function scanQueue(): Limiter {
  const g = globalThis as unknown as Record<symbol, Limiter | undefined>
  return (g[KEY] ??= createLimiter(scanConcurrency(), (waiting) => {
    logger.info("scan waiting for its turn", { waiting, concurrency: scanConcurrency() })
  }))
}

import { schedule } from "node-cron"
import { runRefresh } from "@/lib/refresh-run"
import { recordRefreshStatus, refreshFailed } from "@/lib/refresh-status"
import { failInterruptedScanJobs } from "@/lib/scan"
import { runScanAll } from "@/lib/scan-all-run"
import { logger } from "@/lib/logger"
import { areAutoScansPaused } from "@/lib/scan-pause"
import { isDemoMode } from "@/lib/demo-mode"
import { logSlackFailure, notifySlackRefreshFailed, notifySlackScanFailures, notifySlackScanNotRun } from "@/lib/slack"
import { purgeHistory } from "@/lib/retention"
import { checkSourceStatus } from "@/lib/source-status"
import { runHostWatch } from "@/lib/host-watch"

export function startScheduler() {
  // Nothing survived the restart that brought us here, so any job still marked
  // running belongs to the process that stopped.
  failInterruptedScanJobs().catch((err) => {
    logger.error("scheduler: failInterruptedScanJobs failed", { error: err instanceof Error ? err.message : String(err) })
  })

  // The demo's data is scanned in advance; its heretix-api has no more to give.
  if (isDemoMode()) {
    logger.info("scheduler: not started, DEMO_MODE is on")
    return
  }

  // The refresh runs once a day, after heretix-api has imported KEV (09:00) and EPSS
  // (10:00). A scan costs a request or two per asset, so it runs every three hours, so
  // that what heretix-api imports during the day reaches the alerts the same day. :45
  // keeps it off the minutes heretix-api imports in (the 12:45 scan follows the 12:00
  // refresh; 15:45 and 18:45 follow the CVE Record and Microsoft imports at 15:30 and
  // 18:30). The defaults have to match .env.example and docker-compose.yml.
  const refreshSchedule = process.env.CRON_REFRESH ?? "0 12 * * *"
  const scanSchedule = process.env.CRON_SCAN ?? "45 */3 * * *"
  // Once a day, off the :45 scans. Deletes only what Settings → Data retention says; with
  // nothing set it does nothing.
  const purgeSchedule = process.env.CRON_PURGE ?? "15 4 * * *"
  // Whether heretix-api's data sources are up to date (lib/source-status.ts): hourly, and
  // once now, so the dashboard has an answer from the start.
  const sourceCheckSchedule = process.env.CRON_SOURCE_CHECK ?? "20 * * * *"
  const checkSources = () => {
    checkSourceStatus().catch((err) => {
      logger.error("scheduler: checkSourceStatus failed", { error: err instanceof Error ? err.message : String(err) })
    })
  }

  schedule(refreshSchedule, () => {
    runRefresh()
      .then((result) => {
        // A refresh someone started from the Alerts page is still going: it covers today.
        if (!result) { logger.info("scheduler: a metadata refresh is already running, skipping"); return }
        // A Slack message that cannot be sent is not a failed refresh.
        return refreshFailed({ ...result, error: null }) ? notifySlackRefreshFailed(result).catch((err) => logSlackFailure("refresh failed", err)) : undefined
      })
      .catch((err) => {
        const error = err instanceof Error ? err.message : String(err)
        logger.error("scheduler: refreshMetadata failed", { error })
        recordRefreshStatus({ total: 0, failed: 0, error })
          .catch((err) => logger.error("scheduler: recordRefreshStatus failed", { error: err instanceof Error ? err.message : String(err) }))
          .then(() => notifySlackRefreshFailed({ total: 0, failed: 0, error }))
          .catch((err) => logSlackFailure("refresh failed", err))
      })
  })

  schedule(scanSchedule, async () => {
    // Paused in Settings: say so in the log each time, so a pause nobody lifted shows up there too.
    if (await areAutoScansPaused().catch(() => false)) {
      logger.warn("scheduler: automatic scans are paused in Settings, skipping the scheduled scan")
      return
    }
    runScanAll("schedule")
      // One Slack message for the whole run; a notification that itself fails must not become another failure.
      .then((run) => {
        // A run started from the Assets page is still going: it covers today.
        if (!run) { logger.info("scheduler: a scan of all assets is already running, skipping"); return }
        return notifySlackScanFailures({ total: run.total, failures: run.failures })
          .catch((err) => logSlackFailure("scan failures", err))
      })
      .catch((err) => {
        const error = err instanceof Error ? err.message : String(err)
        logger.error("scheduler: scanAllAssets failed", { error })
        notifySlackScanNotRun(error).catch((err) => logSlackFailure("scan not run", err))
      })
  })

  schedule(purgeSchedule, () => {
    purgeHistory().catch((err) => {
      logger.error("scheduler: purgeHistory failed", { error: err instanceof Error ? err.message : String(err) })
    })
  })

  schedule(sourceCheckSchedule, checkSources)
  checkSources()

  // Hourly and not configurable: its gaps are how it tells that this server was down (lib/host-watch.ts).
  const watchHosts = () => {
    runHostWatch().catch((err) => {
      logger.error("scheduler: runHostWatch failed", { error: err instanceof Error ? err.message : String(err) })
    })
  }
  schedule("35 * * * *", watchHosts)
  watchHosts()

  logger.info("scheduler started", { refreshSchedule, scanSchedule, purgeSchedule, sourceCheckSchedule })
}

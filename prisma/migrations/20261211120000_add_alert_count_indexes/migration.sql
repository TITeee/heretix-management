-- Indexes the dashboard and the per-asset summaries count from (index-only scans),
-- in place of the single-column status and findingKey indexes, which they lead with.
-- Building them reads the whole Alert table: 19 s for 3.6 million alerts on a laptop.
-- They take about 1 GB more disk per 3.6 million alerts than the two they replace.

-- DropIndex
DROP INDEX "Alert_findingKey_idx";

-- DropIndex
DROP INDEX "Alert_status_idx";

-- CreateIndex
CREATE INDEX "Alert_detectedAt_idx" ON "Alert"("detectedAt");

-- CreateIndex
CREATE INDEX "Alert_resolvedAt_idx" ON "Alert"("resolvedAt");

-- CreateIndex
CREATE INDEX "Alert_counts_idx" ON "Alert"("status", "severityTier", "isKev", "dueDate", "detectedAt", "resolvedAt", "resolveReason", "assetId", "packageName", "cvssScore");

-- CreateIndex
CREATE INDEX "Alert_findingKey_counts_idx" ON "Alert"("findingKey", "status", "severityTier", "isKev", "dueDate", "detectedAt", "resolvedAt", "resolveReason", "assetId", "sourcePackage", "packageName");

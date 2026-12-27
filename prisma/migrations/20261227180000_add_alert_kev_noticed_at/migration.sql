-- When a CVE was found to have joined KEV after its alert was raised: the KEV due date counts from there.
-- AlterTable
ALTER TABLE "Alert" ADD COLUMN "kevNoticedAt" TIMESTAMP(3);

-- The timeline has it for the alerts already there.
UPDATE "Alert" a SET "kevNoticedAt" = e.at
FROM (SELECT "alertId", max("createdAt") AS at FROM "AlertEvent" WHERE "type" = 'kev_added' GROUP BY "alertId") e
WHERE e."alertId" = a."id" AND a."isKev";

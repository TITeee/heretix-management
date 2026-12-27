-- What CISA's BOD 26-04 timelines need, and the timeline an alert has under them.
-- AlterTable
ALTER TABLE "Alert" ADD COLUMN "kevDateAdded" TIMESTAMP(3),
ADD COLUMN "ssvcAutomatable" TEXT,
ADD COLUMN "ssvcTechnicalImpact" TEXT,
ADD COLUMN "bodTimeline" TEXT;

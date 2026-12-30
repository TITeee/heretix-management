-- What heretix-cli remediate last reported it applied on a host, for the asset page.
-- AlterTable
ALTER TABLE "Asset" ADD COLUMN "remediatedAt" TIMESTAMP(3),
ADD COLUMN "remediationFailed" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN "remediationSummary" TEXT;

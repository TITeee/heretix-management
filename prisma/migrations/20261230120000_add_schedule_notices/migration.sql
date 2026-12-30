-- For the Slack notices about hosts that report every night (heretix-cli schedule) and about
-- access tokens that expire. All null until an import with the mark, or a notice.
-- AlterTable
ALTER TABLE "Asset" ADD COLUMN "scheduledSeenAt" TIMESTAMP(3), ADD COLUMN "silentNotifiedAt" TIMESTAMP(3);
-- AlterTable
ALTER TABLE "ApiToken" ADD COLUMN "expiryNotifiedAt" TIMESTAMP(3);

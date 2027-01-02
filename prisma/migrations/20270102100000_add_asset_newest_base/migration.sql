-- The newest build of the image an image asset is built on, for the Remediation tab.
-- AlterTable
ALTER TABLE "Asset" ADD COLUMN "newestBase" JSONB;

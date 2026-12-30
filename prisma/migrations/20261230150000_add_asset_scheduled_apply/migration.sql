-- Whether a host that reports every night also applies updates by itself ("kev"), for the Assets page.
-- AlterTable
ALTER TABLE "Asset" ADD COLUMN "scheduledApply" TEXT;

-- Why heretix-cli remediate left updates out on a host, for the Remediation tab.
-- AlterTable
ALTER TABLE "Asset" ADD COLUMN "updateNotes" JSONB;

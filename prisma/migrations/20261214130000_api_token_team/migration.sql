-- AlterTable
ALTER TABLE "ApiToken" ADD COLUMN "teamId" TEXT,
ADD COLUMN "teamRemoved" BOOLEAN NOT NULL DEFAULT false;

-- AddForeignKey
ALTER TABLE "ApiToken" ADD CONSTRAINT "ApiToken_teamId_fkey" FOREIGN KEY ("teamId") REFERENCES "Team"("id") ON DELETE SET NULL ON UPDATE CASCADE;

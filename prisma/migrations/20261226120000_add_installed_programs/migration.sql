-- CreateTable
CREATE TABLE "InstalledProgram" (
    "id" TEXT NOT NULL,
    "assetId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "publisher" TEXT,
    "installedFor" TEXT[] DEFAULT ARRAY[]::TEXT[],

    CONSTRAINT "InstalledProgram_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "InstalledProgram_assetId_name_version_key" ON "InstalledProgram"("assetId", "name", "version");

-- AddForeignKey
ALTER TABLE "InstalledProgram" ADD CONSTRAINT "InstalledProgram_assetId_fkey" FOREIGN KEY ("assetId") REFERENCES "Asset"("id") ON DELETE CASCADE ON UPDATE CASCADE;

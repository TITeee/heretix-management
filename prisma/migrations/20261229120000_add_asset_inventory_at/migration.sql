-- When the asset's packages were collected (its SBOM's own timestamp). "scannedAt" does not say:
-- an import sets it to that (or to the time of the import, for an SBOM without one), and the next scan overwrites it with its own time. Null until the
-- next import: the time of an earlier one was not kept.
-- AlterTable
ALTER TABLE "Asset" ADD COLUMN "inventoryAt" TIMESTAMP(3);

-- "Public Endpoint" is no longer a default tag: whether a package is reachable from the internet
-- depends on the asset it runs on, which a tag on the package name cannot say, and "Internet Facing"
-- (an asset tag) already marks exposure. Package tags themselves stay.
--
-- A fresh install gets the tag from an earlier migration, so it is removed when no package has it.
-- One that has packages tagged keeps it as an ordinary tag, no longer a default (which makes it
-- editable and deletable), with the packages it was given to.
UPDATE "Tag" SET "isDefault" = false, "updatedAt" = NOW() WHERE "name" = 'Public Endpoint';

DELETE FROM "Tag" t
WHERE t."name" = 'Public Endpoint'
  AND NOT EXISTS (SELECT 1 FROM "PackageTag" p WHERE p."tagId" = t."id");

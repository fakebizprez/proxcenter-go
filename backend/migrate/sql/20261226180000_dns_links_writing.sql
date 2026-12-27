-- The set that is about to take the place of the one in seen, until it is sure that it did.
-- A request can arrive after its answer was lost, and what it wrote is ours.
ALTER TABLE "dns_links" ADD COLUMN "writing" TEXT NOT NULL DEFAULT '';

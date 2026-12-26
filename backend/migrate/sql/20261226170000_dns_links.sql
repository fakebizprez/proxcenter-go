-- Records that follow something, and names of public addresses. See docs/tenant-dns.md.
-- All times are in UTC.

-- The zones for names of addresses, such as 113.0.203.in-addr.arpa, in which tenants may
-- set the names of theirs.
ALTER TABLE "dns_servers" ADD COLUMN "reverse_zones" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

-- A set of records that ProxCenter keeps right by itself. It is in a zone of a tenant, or
-- in reverse_zone, which belongs to the provider. kind and target say what it follows, such
-- as a row of public_ips, and nothing points there: the record goes after its address.
-- content is the name of an address, and empty for a record that has the address itself.
-- seen stands for the set that we may change: what we wrote last, or what a person saw who
-- chose this. asked grows with each change of the target, and done is how far we have
-- followed. So a change that comes while one is written is not lost.
CREATE TABLE "dns_links" (
    "id" TEXT NOT NULL,
    "server_id" TEXT NOT NULL,
    "zone_id" TEXT,
    "reverse_zone" TEXT NOT NULL DEFAULT '',
    "vdc_id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "target" TEXT NOT NULL,
    "content" TEXT NOT NULL DEFAULT '',
    "ttl" INTEGER NOT NULL,
    "seen" TEXT NOT NULL,
    "asked" INTEGER NOT NULL,
    "done" INTEGER NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "dns_links_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "dns_links_place_check" CHECK (("zone_id" IS NULL) = ("reverse_zone" <> ''))
);

CREATE UNIQUE INDEX "dns_links_zone_id_name_type_key" ON "dns_links"("zone_id", "name", "type");

CREATE UNIQUE INDEX "dns_links_name_key" ON "dns_links"("name") WHERE "zone_id" IS NULL;

CREATE INDEX "dns_links_kind_target_idx" ON "dns_links"("kind", "target");

ALTER TABLE "dns_links" ADD CONSTRAINT "dns_links_zone_id_fkey" FOREIGN KEY ("zone_id") REFERENCES "dns_zones"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "dns_links" ADD CONSTRAINT "dns_links_server_id_fkey" FOREIGN KEY ("server_id") REFERENCES "dns_servers"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

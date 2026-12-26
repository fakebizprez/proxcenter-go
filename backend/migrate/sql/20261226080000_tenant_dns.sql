-- Domains of tenants on the provider's PowerDNS servers. See docs/tenant-dns.md.
-- All times are in UTC. Records are not here: PowerDNS has them. "found" is what
-- did not fit when the zones of the server were last compared with "dns_zones".
CREATE TABLE "dns_servers" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "api_url" TEXT NOT NULL,
    "api_key_enc" TEXT NOT NULL,
    "server_id" TEXT NOT NULL,
    "ca" TEXT NOT NULL DEFAULT '',
    "name_servers" TEXT[] NOT NULL,
    "kind" TEXT NOT NULL,
    "soa" JSONB NOT NULL,
    "ttl" JSONB NOT NULL,
    "parents" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "reserved" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "hold_days" INTEGER NOT NULL,
    "paused" BOOLEAN NOT NULL DEFAULT false,
    "looked_at" TIMESTAMP(3),
    "problem" TEXT NOT NULL DEFAULT '',
    "found" JSONB NOT NULL DEFAULT '[]',
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "dns_servers_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "dns_servers_name_key" ON "dns_servers"("name");

-- Which virtual datacenter may use which server, for how many zones, and below
-- which parent domains it gets names without a proof.
CREATE TABLE "dns_grants" (
    "vdc_id" TEXT NOT NULL,
    "server_id" TEXT NOT NULL,
    "most" INTEGER NOT NULL,
    "parents" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "dns_grants_pkey" PRIMARY KEY ("vdc_id")
);

CREATE INDEX "dns_grants_server_id_idx" ON "dns_grants"("server_id");

-- state is waiting, making, active or removing, and basis is proof, parent or
-- provider. mark is in the field "account" of the zone in PowerDNS, and says
-- there that the zone is this row. A waiting row goes after "until". sent_at is
-- when the last request to make or delete the zone went out.
CREATE TABLE "dns_zones" (
    "id" TEXT NOT NULL,
    "server_id" TEXT NOT NULL,
    "vdc_id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "mark" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "basis" TEXT NOT NULL,
    "proof" TEXT NOT NULL DEFAULT '',
    "until" TIMESTAMP(3) NOT NULL,
    "looked_at" TIMESTAMP(3),
    "sent_at" TIMESTAMP(3),
    "problem" TEXT NOT NULL DEFAULT '',
    "made_by" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "dns_zones_pkey" PRIMARY KEY ("id")
);

-- Two may try for one name, and one can have it.
CREATE UNIQUE INDEX "dns_zones_name_key" ON "dns_zones"("name") WHERE "state" <> 'waiting';

CREATE UNIQUE INDEX "dns_zones_vdc_id_name_key" ON "dns_zones"("vdc_id", "name");

CREATE UNIQUE INDEX "dns_zones_mark_key" ON "dns_zones"("mark");

CREATE INDEX "dns_zones_server_id_idx" ON "dns_zones"("server_id");

-- Names below a parent domain that were given back, and that nobody but their
-- tenant gets before "until". Nothing here is a foreign key: a hold outlives the
-- tenant.
CREATE TABLE "dns_freed" (
    "name" TEXT NOT NULL,
    "server_id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "vdc_id" TEXT NOT NULL,
    "until" TIMESTAMP(3) NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "dns_freed_pkey" PRIMARY KEY ("name")
);

CREATE INDEX "dns_freed_vdc_id_idx" ON "dns_freed"("vdc_id");

ALTER TABLE "dns_grants" ADD CONSTRAINT "dns_grants_vdc_id_fkey" FOREIGN KEY ("vdc_id") REFERENCES "vdcs"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "dns_grants" ADD CONSTRAINT "dns_grants_server_id_fkey" FOREIGN KEY ("server_id") REFERENCES "dns_servers"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "dns_zones" ADD CONSTRAINT "dns_zones_vdc_id_fkey" FOREIGN KEY ("vdc_id") REFERENCES "vdcs"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "dns_zones" ADD CONSTRAINT "dns_zones_server_id_fkey" FOREIGN KEY ("server_id") REFERENCES "dns_servers"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

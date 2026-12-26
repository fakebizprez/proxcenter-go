-- Public addresses for tenants, see docs/public-addresses.md. All times are in
-- UTC, and addresses are texts such as 203.0.113.10.

-- network and vlan are what a card on the pool names. bridge, tag and vnets are
-- what is behind that: the bridge of the nodes, the VLAN there (0 for none), and
-- the VNets on this bridge with the VLAN of each. looked_at is the last look at the
-- cluster that saw everything. missing_on are the nodes without the network, found
-- the addresses that the look saw where they did not come from here, strays the cards
-- that did not either, and problem why the last look failed.
CREATE TABLE "public_ip_pools" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "connection_id" TEXT NOT NULL,
    "network" TEXT NOT NULL,
    "vlan" INTEGER,
    "bridge" TEXT NOT NULL,
    "tag" INTEGER NOT NULL,
    "vnets" JSONB NOT NULL DEFAULT '{}',
    "cidr" TEXT NOT NULL,
    "gateway" TEXT NOT NULL,
    "first" TEXT NOT NULL,
    "last" TEXT NOT NULL,
    "reserved" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "dns" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "rest_hours" INTEGER NOT NULL,
    "looked_at" TIMESTAMP(3),
    "missing_on" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "found" JSONB NOT NULL DEFAULT '[]',
    "strays" JSONB NOT NULL DEFAULT '[]',
    "problem" TEXT NOT NULL DEFAULT '',
    "created_by" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "public_ip_pools_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "public_ip_pools_name_key" ON "public_ip_pools"("name");

CREATE INDEX "public_ip_pools_connection_id_idx" ON "public_ip_pools"("connection_id");

-- How many addresses of a pool a virtual datacenter may have.
CREATE TABLE "public_ip_grants" (
    "pool_id" TEXT NOT NULL,
    "vdc_id" TEXT NOT NULL,
    "most" INTEGER NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "public_ip_grants_pkey" PRIMARY KEY ("pool_id", "vdc_id")
);

CREATE INDEX "public_ip_grants_vdc_id_idx" ON "public_ip_grants"("vdc_id");

-- One row for each time an address was taken. Nothing here points at a pool or a
-- virtual datacenter, because the history outlives both, and their names are those
-- of then. busy says that nobody else gets the address, also while it rests until
-- rest_until. An owner is a part of ProxCenter that has the address, such as a
-- balancer, and picked says that it was taken for that. problem is what is left to
-- say about a card that is not there any more, such as why it never came.
CREATE TABLE "public_ips" (
    "id" TEXT NOT NULL,
    "address" TEXT NOT NULL,
    "pool_id" TEXT NOT NULL,
    "pool_name" TEXT NOT NULL,
    "vdc_id" TEXT NOT NULL,
    "vdc_name" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "tenant_name" TEXT NOT NULL,
    "owner_kind" TEXT NOT NULL DEFAULT '',
    "owner_id" TEXT NOT NULL DEFAULT '',
    "picked" BOOLEAN NOT NULL DEFAULT false,
    "mac" TEXT NOT NULL,
    "note" TEXT NOT NULL DEFAULT '',
    "open" JSONB NOT NULL DEFAULT '[]',
    "problem" TEXT NOT NULL DEFAULT '',
    "taken_at" TIMESTAMP(3) NOT NULL,
    "taken_by" TEXT,
    "given_back_at" TIMESTAMP(3),
    "given_back_by" TEXT,
    "rest_until" TIMESTAMP(3),
    "busy" BOOLEAN NOT NULL,

    CONSTRAINT "public_ips_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "public_ips_busy_check" CHECK ("busy" OR "given_back_at" IS NOT NULL)
);

CREATE UNIQUE INDEX "public_ips_address_key" ON "public_ips"("address") WHERE "busy";

CREATE INDEX "public_ips_address_taken_at_idx" ON "public_ips"("address", "taken_at");

CREATE INDEX "public_ips_vdc_id_idx" ON "public_ips"("vdc_id");

CREATE INDEX "public_ips_pool_id_idx" ON "public_ips"("pool_id");

-- The card of a guest that has an address, from before it is plugged in until it is
-- surely gone. node is where the guest was last. took is what was taken from the guest
-- for it, such as the gateway of its private card. effects are what its tenant still
-- has to know since plugged_at, and also_open the rules of others that let something in
-- by this card. alerts are what does not fit, as the job saw it last. owned says that
-- the address has an owner, whose machines may share it.
-- holder and beat are of the server that works on it now.
CREATE TABLE "public_ip_cards" (
    "id" TEXT NOT NULL,
    "ip_id" TEXT NOT NULL,
    "connection_id" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "kind" TEXT NOT NULL,
    "name" TEXT NOT NULL DEFAULT '',
    "node" TEXT NOT NULL DEFAULT '',
    "identity" TEXT NOT NULL,
    "card" TEXT NOT NULL,
    "mac" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "way" TEXT NOT NULL,
    "owned" BOOLEAN NOT NULL DEFAULT false,
    "took" JSONB NOT NULL DEFAULT '{}',
    "effects" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "also_open" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "plugged_at" TIMESTAMP(3),
    "problem" TEXT NOT NULL DEFAULT '',
    "alerts" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "seen_at" TIMESTAMP(3),
    "missing_since" TIMESTAMP(3),
    "holder" TEXT NOT NULL DEFAULT '',
    "beat" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "public_ip_cards_pkey" PRIMARY KEY ("id")
);

-- A guest has one public address at most.
CREATE UNIQUE INDEX "public_ip_cards_connection_id_vmid_key" ON "public_ip_cards"("connection_id", "vmid");

CREATE UNIQUE INDEX "public_ip_cards_ip_id_key" ON "public_ip_cards"("ip_id") WHERE NOT "owned";

CREATE INDEX "public_ip_cards_ip_id_idx" ON "public_ip_cards"("ip_id");

-- What people should know about a copy or a restored guest that could not be finished,
-- until it is put right. about says what: a public card that is still there, a way out
-- that is missing, or a start that was left out.
CREATE TABLE "public_ip_notes" (
    "connection_id" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "about" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "message" TEXT NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "public_ip_notes_pkey" PRIMARY KEY ("connection_id", "vmid", "about")
);

ALTER TABLE "public_ip_notes" ADD CONSTRAINT "public_ip_notes_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "public_ip_notes" ADD CONSTRAINT "public_ip_notes_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "public_ip_pools" ADD CONSTRAINT "public_ip_pools_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "provider_connections"("connection_id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "public_ip_grants" ADD CONSTRAINT "public_ip_grants_pool_id_fkey" FOREIGN KEY ("pool_id") REFERENCES "public_ip_pools"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "public_ip_grants" ADD CONSTRAINT "public_ip_grants_vdc_id_fkey" FOREIGN KEY ("vdc_id") REFERENCES "vdcs"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "public_ip_cards" ADD CONSTRAINT "public_ip_cards_ip_id_fkey" FOREIGN KEY ("ip_id") REFERENCES "public_ips"("id") ON DELETE CASCADE ON UPDATE CASCADE;

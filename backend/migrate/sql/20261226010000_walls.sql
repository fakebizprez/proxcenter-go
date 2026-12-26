-- Guests that may send only from their own addresses, see docs/guest-walls.md.
-- All times are in UTC. A guest that is just being made has no identity yet.
-- spoofing and blocked are the two switches. switched is what was switched on
-- in Proxmox, with the value before, lists what each card was last allowed, and
-- servers the name servers that a blocked guest may ask. shown is what the job saw
-- last, for the list of a virtual datacenter.
-- agreed is what else takes effect and a person has seen. up_at says since when
-- all of it is there, and gone_at since when the number may be free.
CREATE TABLE "guest_walls" (
    "connection_id" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "kind" TEXT NOT NULL,
    "name" TEXT NOT NULL DEFAULT '',
    "identity" TEXT NOT NULL DEFAULT '',
    "spoofing" BOOLEAN NOT NULL,
    "blocked" BOOLEAN NOT NULL DEFAULT false,
    "dns" TEXT[],
    "allowed" JSONB NOT NULL DEFAULT '[]',
    "switched" JSONB NOT NULL DEFAULT '{}',
    "agreed" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "lists" JSONB NOT NULL DEFAULT '{}',
    "servers" JSONB NOT NULL DEFAULT '[]',
    "state" TEXT NOT NULL,
    "problem" TEXT NOT NULL DEFAULT '',
    "shown" JSONB,
    "up_at" TIMESTAMP(3),
    "gone_at" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "guest_walls_pkey" PRIMARY KEY ("connection_id", "vmid")
);

-- Addresses that somebody needs at a card, besides those that were given out.
-- who_kind is person, container for the one in the configuration, or a feature
-- of ours with its id. Without an address the card is stopped.
CREATE TABLE "guest_wall_addresses" (
    "id" TEXT NOT NULL,
    "connection_id" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "card" TEXT NOT NULL,
    "address" TEXT,
    "subnet_id" TEXT,
    "who_kind" TEXT NOT NULL,
    "who_id" TEXT NOT NULL DEFAULT '',
    "note" TEXT NOT NULL DEFAULT '',
    "created_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "guest_wall_addresses_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "guest_wall_addresses_once_key" ON "guest_wall_addresses"("connection_id", "vmid", "card", "who_kind", "who_id", "address") NULLS NOT DISTINCT;

CREATE INDEX "guest_wall_addresses_subnet_id_idx" ON "guest_wall_addresses"("subnet_id");

-- An address in the configuration of two guests belongs to the first one.
CREATE UNIQUE INDEX "guest_wall_addresses_own_key" ON "guest_wall_addresses"("subnet_id", "address") WHERE "who_kind" = 'container';

-- Whether new guests of a virtual datacenter are held. They are without a row.
CREATE TABLE "vdc_walls" (
    "vdc_id" TEXT NOT NULL,
    "automatic" BOOLEAN NOT NULL,

    CONSTRAINT "vdc_walls_pkey" PRIMARY KEY ("vdc_id")
);

ALTER TABLE "guest_walls" ADD CONSTRAINT "guest_walls_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "guest_wall_addresses" ADD CONSTRAINT "guest_wall_addresses_guest_fkey" FOREIGN KEY ("connection_id", "vmid") REFERENCES "guest_walls"("connection_id", "vmid") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "guest_wall_addresses" ADD CONSTRAINT "guest_wall_addresses_subnet_id_fkey" FOREIGN KEY ("subnet_id") REFERENCES "vdc_subnets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "vdc_walls" ADD CONSTRAINT "vdc_walls_vdc_id_fkey" FOREIGN KEY ("vdc_id") REFERENCES "vdcs"("id") ON DELETE CASCADE ON UPDATE CASCADE;

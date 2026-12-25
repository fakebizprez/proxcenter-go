-- Zones between guests, written by the Go server. See docs/zones.md.
-- All times are in UTC. tag is the name of the set and the group in Proxmox.
-- made says that something of the zone may be there. applied is the mode that
-- the last finished run gave it.
CREATE TABLE "zones" (
    "id" TEXT NOT NULL,
    "connection_id" TEXT NOT NULL,
    "tag" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "note" TEXT NOT NULL DEFAULT '',
    "mode" TEXT NOT NULL DEFAULT 'off',
    "applied" TEXT NOT NULL DEFAULT 'off',
    "watched_since" TIMESTAMP(3),
    "made" BOOLEAN NOT NULL DEFAULT false,
    "created_by" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "zones_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "zones_connection_id_name_key" ON "zones"("connection_id", "name");

CREATE UNIQUE INDEX "zones_connection_id_tag_key" ON "zones"("connection_id", "tag");

-- What a zone lets in. source is zone, net or any.
CREATE TABLE "zone_rules" (
    "id" TEXT NOT NULL,
    "zone_id" TEXT NOT NULL,
    "position" INTEGER NOT NULL,
    "source" TEXT NOT NULL,
    "source_zone" TEXT,
    "net" TEXT NOT NULL DEFAULT '',
    "proto" TEXT NOT NULL DEFAULT '',
    "ports" TEXT NOT NULL DEFAULT '',
    "note" TEXT NOT NULL DEFAULT '',

    CONSTRAINT "zone_rules_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "zone_rules_zone_id_idx" ON "zone_rules"("zone_id");

-- A guest without a zone stays until all of ours is taken from it. sets names
-- the sets that hold its addresses, applied_typed the typed addresses as they
-- were applied, and switched what was switched on for it.
CREATE TABLE "zone_guests" (
    "connection_id" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "zone_id" TEXT,
    "kind" TEXT NOT NULL DEFAULT '',
    "name" TEXT NOT NULL DEFAULT '',
    "typed" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "found" JSONB NOT NULL DEFAULT '[]',
    "sets" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "applied_typed" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "switched" JSONB,
    "gone" BOOLEAN NOT NULL DEFAULT false,

    CONSTRAINT "zone_guests_pkey" PRIMARY KEY ("connection_id", "vmid")
);

CREATE INDEX "zone_guests_zone_id_idx" ON "zone_guests"("zone_id");

-- How the last look at the addresses of a cluster went.
CREATE TABLE "zone_looks" (
    "connection_id" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "problem" TEXT NOT NULL DEFAULT '',

    CONSTRAINT "zone_looks_pkey" PRIMARY KEY ("connection_id")
);

CREATE TABLE "zone_runs" (
    "id" TEXT NOT NULL,
    "connection_id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "stopping" BOOLEAN NOT NULL DEFAULT false,
    "after" JSONB NOT NULL DEFAULT '{}',
    "error" TEXT,
    "started_by" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL,
    "finished_at" TIMESTAMP(3),
    "holder" TEXT,
    "beat" TIMESTAMP(3),

    CONSTRAINT "zone_runs_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "zone_runs_connection_id_created_at_idx" ON "zone_runs"("connection_id", "created_at");

-- One run for each cluster.
CREATE UNIQUE INDEX "zone_runs_open_key" ON "zone_runs"("connection_id") WHERE "status" IN ('running', 'waiting', 'interrupted');

CREATE TABLE "zone_steps" (
    "run_id" TEXT NOT NULL,
    "position" INTEGER NOT NULL,
    "kind" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "changes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "target" JSONB NOT NULL DEFAULT '{}',
    "status" TEXT NOT NULL DEFAULT 'open',
    "note" TEXT NOT NULL DEFAULT '',
    "error" TEXT,
    "started_at" TIMESTAMP(3),
    "finished_at" TIMESTAMP(3),

    CONSTRAINT "zone_steps_pkey" PRIMARY KEY ("run_id", "position")
);

ALTER TABLE "zones" ADD CONSTRAINT "zones_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "zone_rules" ADD CONSTRAINT "zone_rules_zone_id_fkey" FOREIGN KEY ("zone_id") REFERENCES "zones"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "zone_rules" ADD CONSTRAINT "zone_rules_source_zone_fkey" FOREIGN KEY ("source_zone") REFERENCES "zones"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "zone_guests" ADD CONSTRAINT "zone_guests_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "zone_guests" ADD CONSTRAINT "zone_guests_zone_id_fkey" FOREIGN KEY ("zone_id") REFERENCES "zones"("id") ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "zone_looks" ADD CONSTRAINT "zone_looks_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "zone_runs" ADD CONSTRAINT "zone_runs_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "zone_steps" ADD CONSTRAINT "zone_steps_run_id_fkey" FOREIGN KEY ("run_id") REFERENCES "zone_runs"("id") ON DELETE CASCADE ON UPDATE CASCADE;

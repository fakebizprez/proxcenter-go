-- Load of graphics cards, written by the Go server. See docs/cards.md.
-- kind is node or guest, and name a node or the number of a guest. vmid is 0
-- for a reading of the node. All times are in UTC.
CREATE TABLE "card_places" (
    "connection_id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "at" TIMESTAMP(3),
    "problem" TEXT NOT NULL DEFAULT '',

    CONSTRAINT "card_places_pkey" PRIMARY KEY ("connection_id", "kind", "name")
);

CREATE TABLE "card_readings" (
    "connection_id" TEXT NOT NULL,
    "card" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "load" DOUBLE PRECISION,
    "memory" DOUBLE PRECISION,
    "memory_size" DOUBLE PRECISION,
    "temperature" DOUBLE PRECISION,
    "power" DOUBLE PRECISION,
    "power_limit" DOUBLE PRECISION,

    CONSTRAINT "card_readings_pkey" PRIMARY KEY ("connection_id", "card", "vmid", "at")
);

CREATE INDEX "card_readings_at_idx" ON "card_readings"("at");

ALTER TABLE "card_places" ADD CONSTRAINT "card_places_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "card_readings" ADD CONSTRAINT "card_readings_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

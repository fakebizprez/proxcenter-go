-- Load of nodes, guests and storages by the hour, written by the Go server.
-- See docs/load.md. "at" is the start of the hour, in UTC.
CREATE TABLE "load_hours" (
    "connection_id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "object" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "readings" INTEGER NOT NULL,
    "cores" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "cpu_sum" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "cpu_peak" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "memory_sum" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "memory_peak" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "memory_size" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "disk_used" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "disk_size" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "net_in" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "net_out" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "disk_read" DOUBLE PRECISION NOT NULL DEFAULT 0,
    "disk_written" DOUBLE PRECISION NOT NULL DEFAULT 0,

    CONSTRAINT "load_hours_pkey" PRIMARY KEY ("connection_id", "kind", "object", "at")
);

CREATE INDEX "load_hours_at_idx" ON "load_hours"("at");

ALTER TABLE "load_hours" ADD CONSTRAINT "load_hours_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

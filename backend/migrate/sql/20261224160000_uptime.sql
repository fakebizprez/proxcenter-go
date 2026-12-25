-- When nodes, clusters and guests were up, written by the Go server. See
-- docs/availability.md. All times are in UTC.

-- What was last known. "object" is empty for a cluster.
CREATE TABLE "uptime_objects" (
    "connection_id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "object" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "name" TEXT NOT NULL DEFAULT '',
    "type" TEXT NOT NULL DEFAULT '',
    "node" TEXT NOT NULL DEFAULT '',
    "pool" TEXT NOT NULL DEFAULT '',
    "tags" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],

    CONSTRAINT "uptime_objects_pkey" PRIMARY KEY ("connection_id", "kind", "object")
);

-- A row for each change of the state, or of the node of a guest.
CREATE TABLE "uptime_states" (
    "connection_id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "object" TEXT NOT NULL,
    "since" TIMESTAMP(3) NOT NULL,
    "state" TEXT NOT NULL,
    "node" TEXT NOT NULL DEFAULT '',

    CONSTRAINT "uptime_states_pkey" PRIMARY KEY ("connection_id", "kind", "object", "since")
);

-- The times in which a cluster answered.
CREATE TABLE "uptime_seen" (
    "connection_id" TEXT NOT NULL,
    "from_at" TIMESTAMP(3) NOT NULL,
    "to_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "uptime_seen_pkey" PRIMARY KEY ("connection_id", "from_at")
);

ALTER TABLE "uptime_objects" ADD CONSTRAINT "uptime_objects_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "uptime_states" ADD CONSTRAINT "uptime_states_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "uptime_seen" ADD CONSTRAINT "uptime_seen_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

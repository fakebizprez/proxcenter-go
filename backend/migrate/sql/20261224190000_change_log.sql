-- What was changed in the clusters, written by the Go server. See
-- docs/changes.md. All times are in UTC.

-- The configuration as it was read last.
CREATE TABLE "change_objects" (
    "connection_id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "object" TEXT NOT NULL,
    "name" TEXT NOT NULL DEFAULT '',
    "node" TEXT NOT NULL DEFAULT '',
    "fields" JSONB NOT NULL,

    CONSTRAINT "change_objects_pkey" PRIMARY KEY ("connection_id", "kind", "object")
);

-- When each kind was read last.
CREATE TABLE "change_seen" (
    "connection_id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "change_seen_pkey" PRIMARY KEY ("connection_id", "kind")
);

-- fields is a list of {"key", "before", "after"}.
CREATE TABLE "change_log" (
    "id" BIGSERIAL NOT NULL,
    "connection_id" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "since" TIMESTAMP(3) NOT NULL,
    "kind" TEXT NOT NULL,
    "object" TEXT NOT NULL,
    "name" TEXT NOT NULL DEFAULT '',
    "node" TEXT NOT NULL DEFAULT '',
    "action" TEXT NOT NULL,
    "fields" JSONB NOT NULL,
    "who" TEXT[] NOT NULL,

    CONSTRAINT "change_log_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "change_log_connection_id_at_idx" ON "change_log"("connection_id", "at");
CREATE INDEX "change_log_at_idx" ON "change_log"("at");

ALTER TABLE "change_objects" ADD CONSTRAINT "change_objects_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "change_seen" ADD CONSTRAINT "change_seen_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "change_log" ADD CONSTRAINT "change_log_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

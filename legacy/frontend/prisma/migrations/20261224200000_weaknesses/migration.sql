-- Known weaknesses of nodes, written by the Go server. See docs/weaknesses.md.
-- found is a list of weaknesses. All times are in UTC.
CREATE TABLE "weakness_nodes" (
    "connection_id" TEXT NOT NULL,
    "node" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "release" TEXT NOT NULL DEFAULT '',
    "packages" INTEGER NOT NULL DEFAULT 0,
    "unjudged" INTEGER NOT NULL DEFAULT 0,
    "problem" TEXT NOT NULL DEFAULT '',
    "found" JSONB NOT NULL,

    CONSTRAINT "weakness_nodes_pkey" PRIMARY KEY ("connection_id", "node")
);

ALTER TABLE "weakness_nodes" ADD CONSTRAINT "weakness_nodes_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

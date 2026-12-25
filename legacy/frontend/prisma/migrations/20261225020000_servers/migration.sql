-- The Go servers that share this database. See docs/standby.md. holder is a
-- name of the running process. wanted is when somebody asked for this server
-- to be in charge.
CREATE TABLE "servers" (
    "name" TEXT NOT NULL,
    "holder" TEXT NOT NULL,
    "address" TEXT NOT NULL DEFAULT '',
    "version" TEXT NOT NULL,
    "started" TIMESTAMPTZ(3) NOT NULL,
    "beat" TIMESTAMPTZ(3) NOT NULL,
    "wanted" TIMESTAMPTZ(3),

    CONSTRAINT "servers_pkey" PRIMARY KEY ("name")
);

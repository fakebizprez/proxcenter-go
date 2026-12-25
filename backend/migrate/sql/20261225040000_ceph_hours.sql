-- How busy and how full the Ceph of a cluster was, by the hour, written by the
-- Go server. See docs/load.md. The sums are divided by readings.
CREATE TABLE "ceph_hours" (
    "connection_id" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "readings" INTEGER NOT NULL,
    "used" DOUBLE PRECISION NOT NULL,
    "size" DOUBLE PRECISION NOT NULL,
    "read_sum" DOUBLE PRECISION NOT NULL,
    "written_sum" DOUBLE PRECISION NOT NULL,
    "read_ops_sum" DOUBLE PRECISION NOT NULL,
    "write_ops_sum" DOUBLE PRECISION NOT NULL,
    "unwell" INTEGER NOT NULL DEFAULT 0,

    CONSTRAINT "ceph_hours_pkey" PRIMARY KEY ("connection_id", "at")
);

ALTER TABLE "ceph_hours" ADD CONSTRAINT "ceph_hours_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

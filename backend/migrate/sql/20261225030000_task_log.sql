-- Finished tasks of the clusters, copied by the Go server. See
-- docs/task-history.md. started and ended are seconds since 1970, as Proxmox
-- gives them.
CREATE TABLE "task_log" (
    "connection_id" TEXT NOT NULL,
    "upid" TEXT NOT NULL,
    "node" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "object" TEXT NOT NULL DEFAULT '',
    "who" TEXT NOT NULL DEFAULT '',
    "status" TEXT NOT NULL,
    "started" BIGINT NOT NULL,
    "ended" BIGINT NOT NULL,

    CONSTRAINT "task_log_pkey" PRIMARY KEY ("connection_id", "upid")
);

CREATE INDEX "task_log_connection_id_started_idx" ON "task_log"("connection_id", "started");

ALTER TABLE "task_log" ADD CONSTRAINT "task_log_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

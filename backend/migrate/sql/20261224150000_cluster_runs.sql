-- Runs that update or empty the nodes of a cluster, written by the Go server.
-- See docs/updates.md. "finished_at" is empty while a run may still go on.
CREATE TABLE "cluster_runs" (
    "id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "connection_id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "ending" BOOLEAN NOT NULL DEFAULT false,
    "halt" BOOLEAN NOT NULL DEFAULT false,
    "choices" JSONB NOT NULL,
    "nodes" JSONB NOT NULL,
    "problem" TEXT NOT NULL DEFAULT '',
    "owner" TEXT NOT NULL,
    "created_by" TEXT NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL,
    "touched_at" TIMESTAMP(3) NOT NULL,
    "finished_at" TIMESTAMP(3),

    CONSTRAINT "cluster_runs_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "cluster_runs_open_key" ON "cluster_runs"("connection_id") WHERE "finished_at" IS NULL;
CREATE INDEX "cluster_runs_tenant_id_created_at_idx" ON "cluster_runs"("tenant_id", "created_at");

CREATE TABLE "cluster_run_lines" (
    "id" BIGSERIAL NOT NULL,
    "run_id" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "node" TEXT NOT NULL,
    "text" TEXT NOT NULL,

    CONSTRAINT "cluster_run_lines_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "cluster_run_lines_run_id_id_idx" ON "cluster_run_lines"("run_id", "id");

ALTER TABLE "cluster_runs" ADD CONSTRAINT "cluster_runs_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "cluster_run_lines" ADD CONSTRAINT "cluster_run_lines_run_id_fkey" FOREIGN KEY ("run_id") REFERENCES "cluster_runs"("id") ON DELETE CASCADE ON UPDATE CASCADE;

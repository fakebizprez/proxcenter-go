-- Replication to another cluster, recovery plans and restore drills of the Go
-- server. See docs/replication.md, docs/site-recovery.md and
-- docs/restore-drills.md. All times are in UTC.
CREATE TABLE "replication_plans" (
    "id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "source_id" TEXT NOT NULL,
    "source_storage" TEXT NOT NULL,
    "target_id" TEXT NOT NULL,
    "target_node" TEXT NOT NULL,
    "target_storage" TEXT NOT NULL,
    "fetch_storage" TEXT NOT NULL,
    "first_number" INTEGER NOT NULL,
    "keep" INTEGER NOT NULL DEFAULT 1,
    "limit_minutes" INTEGER NOT NULL,
    "schedule" JSONB NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "leaving" BOOLEAN NOT NULL DEFAULT false,
    "next_at" TIMESTAMP(3),
    "created_by" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "replication_plans_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "replication_plans_tenant_id_name_key" ON "replication_plans"("tenant_id", "name");
ALTER TABLE "replication_plans" ADD CONSTRAINT "replication_plans_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "replication_plans" ADD CONSTRAINT "replication_plans_source_id_fkey" FOREIGN KEY ("source_id") REFERENCES "Connection"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "replication_plans" ADD CONSTRAINT "replication_plans_target_id_fkey" FOREIGN KEY ("target_id") REFERENCES "Connection"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- A guest of a plan. "copy_id" is the run that made its copy. "state" is
-- copying, moved once a copy took over, or leaving while its copies are deleted.
CREATE TABLE "replication_guests" (
    "plan_id" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "source_id" TEXT NOT NULL,
    "target_id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "state" TEXT NOT NULL DEFAULT 'copying',
    "since" TIMESTAMP(3) NOT NULL,
    "copy_id" TEXT,

    CONSTRAINT "replication_guests_pkey" PRIMARY KEY ("plan_id", "vmid")
);

CREATE UNIQUE INDEX "replication_guests_source_id_vmid_target_id_key" ON "replication_guests"("source_id", "vmid", "target_id");
ALTER TABLE "replication_guests" ADD CONSTRAINT "replication_guests_plan_id_fkey" FOREIGN KEY ("plan_id") REFERENCES "replication_plans"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- One try to copy a guest. The states of its archive and its machine are none,
-- asked before the request goes out, there, going, gone, and given for a machine
-- that took over.
CREATE TABLE "replication_runs" (
    "id" TEXT NOT NULL,
    "plan_id" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "status" TEXT NOT NULL,
    "started_by" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL,
    "started_at" TIMESTAMP(3),
    "taken_at" TIMESTAMP(3),
    "finished_at" TIMESTAMP(3),
    "holder" TEXT,
    "beat" TIMESTAMP(3),
    "source_node" TEXT,
    "storage" TEXT,
    "backup_task" TEXT,
    "archive" TEXT,
    "archive_state" TEXT NOT NULL DEFAULT 'none',
    "size" BIGINT,
    "restore_task" TEXT,
    "machine" INTEGER,
    "machine_node" TEXT,
    "machine_state" TEXT NOT NULL DEFAULT 'none',
    "held_by" TEXT,
    "missing" JSONB,
    "origin" JSONB,
    "error" TEXT,
    "left_why" TEXT,

    CONSTRAINT "replication_runs_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "replication_runs_plan_id_vmid_created_at_idx" ON "replication_runs"("plan_id", "vmid", "created_at");
ALTER TABLE "replication_runs" ADD CONSTRAINT "replication_runs_plan_id_fkey" FOREIGN KEY ("plan_id") REFERENCES "replication_plans"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "site_plans" (
    "id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "source_id" TEXT NOT NULL,
    "target_id" TEXT NOT NULL,
    "groups" JSONB NOT NULL,
    "networks" JSONB NOT NULL,
    "isolated" TEXT NOT NULL DEFAULT '',
    "settle" INTEGER NOT NULL,
    "shutdown" INTEGER NOT NULL,
    "created_by" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "site_plans_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "site_plans_tenant_id_name_key" ON "site_plans"("tenant_id", "name");
ALTER TABLE "site_plans" ADD CONSTRAINT "site_plans_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "site_plans" ADD CONSTRAINT "site_plans_source_id_fkey" FOREIGN KEY ("source_id") REFERENCES "Connection"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "site_plans" ADD CONSTRAINT "site_plans_target_id_fkey" FOREIGN KEY ("target_id") REFERENCES "Connection"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- "snapshot" is the plan as it was at the start. The status is running, waiting,
-- interrupted, done, failed or ended. The first three are open. "ending" is set
-- once somebody ended it, while it cleans up.
CREATE TABLE "site_runs" (
    "id" TEXT NOT NULL,
    "plan_id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "snapshot" JSONB NOT NULL,
    "started_by" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL,
    "finished_at" TIMESTAMP(3),
    "holder" TEXT,
    "beat" TIMESTAMP(3),
    "ending" BOOLEAN NOT NULL DEFAULT false,
    "error" TEXT,

    CONSTRAINT "site_runs_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "site_runs_open_key" ON "site_runs"("plan_id") WHERE "status" IN ('running', 'waiting', 'interrupted');
CREATE INDEX "site_runs_plan_id_created_at_idx" ON "site_runs"("plan_id", "created_at");
ALTER TABLE "site_runs" ADD CONSTRAINT "site_runs_plan_id_fkey" FOREIGN KEY ("plan_id") REFERENCES "site_plans"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "site_steps" (
    "run_id" TEXT NOT NULL,
    "position" INTEGER NOT NULL,
    "kind" TEXT NOT NULL,
    "vmid" INTEGER,
    "title" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'open',
    "detail" JSONB NOT NULL DEFAULT '{}',
    "error" TEXT,
    "started_at" TIMESTAMP(3),
    "finished_at" TIMESTAMP(3),

    CONSTRAINT "site_steps_pkey" PRIMARY KEY ("run_id", "position")
);

ALTER TABLE "site_steps" ADD CONSTRAINT "site_steps_run_id_fkey" FOREIGN KEY ("run_id") REFERENCES "site_runs"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "drill_plans" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "connection_id" TEXT NOT NULL,
    "storage" TEXT NOT NULL,
    "node" TEXT NOT NULL,
    "target_storage" TEXT NOT NULL,
    "guests" INTEGER[],
    "at_once" INTEGER NOT NULL DEFAULT 0,
    "first_number" INTEGER NOT NULL,
    "settle" INTEGER NOT NULL,
    "schedule" JSONB NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "next_at" TIMESTAMP(3),
    "problem" TEXT,
    "created_by" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "drill_plans_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "drill_plans_name_key" ON "drill_plans"("name");
ALTER TABLE "drill_plans" ADD CONSTRAINT "drill_plans_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- One restored backup. "proof" is agent when the guest agent answered, and ran
-- when the machine only kept running.
CREATE TABLE "drills" (
    "id" TEXT NOT NULL,
    "plan_id" TEXT,
    "connection_id" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "kind" TEXT NOT NULL DEFAULT '',
    "name" TEXT NOT NULL DEFAULT '',
    "storage" TEXT NOT NULL,
    "node" TEXT NOT NULL,
    "target_storage" TEXT NOT NULL,
    "first_number" INTEGER NOT NULL,
    "settle" INTEGER NOT NULL,
    "status" TEXT NOT NULL,
    "archive" TEXT,
    "backup_at" TIMESTAMP(3),
    "restore_task" TEXT,
    "machine" INTEGER,
    "machine_state" TEXT NOT NULL DEFAULT 'none',
    "left_why" TEXT,
    "missing" JSONB,
    "proof" TEXT,
    "note" TEXT,
    "picture" BYTEA,
    "error" TEXT,
    "started_by" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL,
    "started_at" TIMESTAMP(3),
    "finished_at" TIMESTAMP(3),
    "holder" TEXT,
    "beat" TIMESTAMP(3),

    CONSTRAINT "drills_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "drills_connection_id_vmid_created_at_idx" ON "drills"("connection_id", "vmid", "created_at");
ALTER TABLE "drills" ADD CONSTRAINT "drills_plan_id_fkey" FOREIGN KEY ("plan_id") REFERENCES "drill_plans"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "drills" ADD CONSTRAINT "drills_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

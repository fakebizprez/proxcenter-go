-- Work on Kubernetes clusters that takes longer than a request, written by the
-- Go server. See docs/kubernetes-build.md. "lock" is
-- "works_on" while a run is at work, so that no two work on the same thing.
CREATE TABLE "k8s_runs" (
    "id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "cluster_id" TEXT,
    "namespace" TEXT,
    "kind" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "target" TEXT NOT NULL,
    "works_on" TEXT NOT NULL,
    "lock" TEXT,
    "status" TEXT NOT NULL,
    "undoing" BOOLEAN NOT NULL DEFAULT false,
    "stopping" BOOLEAN NOT NULL DEFAULT false,
    "plan" JSONB NOT NULL,
    "kept" JSONB NOT NULL DEFAULT '{}',
    "secret_enc" TEXT,
    "error" TEXT,
    "started_by" TEXT,
    "started_name" TEXT,
    "instance" TEXT NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "started_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "seen_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finished_at" TIMESTAMP(3),

    CONSTRAINT "k8s_runs_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "k8s_runs_lock_key" ON "k8s_runs"("lock");
CREATE INDEX "k8s_runs_tenant_id_created_at_idx" ON "k8s_runs"("tenant_id", "created_at");
CREATE INDEX "k8s_runs_cluster_id_idx" ON "k8s_runs"("cluster_id");

ALTER TABLE "k8s_runs" ADD CONSTRAINT "k8s_runs_cluster_id_fkey" FOREIGN KEY ("cluster_id") REFERENCES "kubernetes_clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "k8s_run_steps" (
    "run_id" TEXT NOT NULL,
    "position" INTEGER NOT NULL,
    "key" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'waiting',
    "started_at" TIMESTAMP(3),
    "finished_at" TIMESTAMP(3),

    CONSTRAINT "k8s_run_steps_pkey" PRIMARY KEY ("run_id", "position")
);

ALTER TABLE "k8s_run_steps" ADD CONSTRAINT "k8s_run_steps_run_id_fkey" FOREIGN KEY ("run_id") REFERENCES "k8s_runs"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "k8s_run_lines" (
    "run_id" TEXT NOT NULL,
    "number" INTEGER NOT NULL,
    "at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "level" TEXT NOT NULL,
    "text" TEXT NOT NULL,

    CONSTRAINT "k8s_run_lines_pkey" PRIMARY KEY ("run_id", "number")
);

ALTER TABLE "k8s_run_lines" ADD CONSTRAINT "k8s_run_lines_run_id_fkey" FOREIGN KEY ("run_id") REFERENCES "k8s_runs"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- What is needed to look after a cluster that was built here: how it was
-- built, the SSH key of its machines and the token with which nodes join.
-- "id" is that of the run that built it, and the provisioning_run_id of the
-- cluster. "cluster_id" is empty until the cluster is registered.
CREATE TABLE "k8s_builds" (
    "id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "cluster_id" TEXT,
    "connection_id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "layout" JSONB NOT NULL,
    "secret_enc" TEXT NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "k8s_builds_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "k8s_builds_cluster_id_key" ON "k8s_builds"("cluster_id");
CREATE UNIQUE INDEX "k8s_builds_tenant_id_name_key" ON "k8s_builds"("tenant_id", "name");

ALTER TABLE "k8s_builds" ADD CONSTRAINT "k8s_builds_cluster_id_fkey" FOREIGN KEY ("cluster_id") REFERENCES "kubernetes_clusters"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- The machines of those clusters. "uuid" is chosen before the machine is made
-- and given to it: only a machine that has it is one of ours.
CREATE TABLE "k8s_machines" (
    "id" TEXT NOT NULL,
    "build_id" TEXT NOT NULL,
    "run_id" TEXT NOT NULL,
    "connection_id" TEXT NOT NULL,
    "node" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "name" TEXT NOT NULL,
    "role" TEXT NOT NULL,
    "address" TEXT NOT NULL,
    "uuid" TEXT NOT NULL,
    "host_key" TEXT,
    "state" TEXT NOT NULL DEFAULT 'planned',
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "k8s_machines_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "k8s_machines_build_id_name_key" ON "k8s_machines"("build_id", "name");
CREATE UNIQUE INDEX "k8s_machines_connection_id_vmid_key" ON "k8s_machines"("connection_id", "vmid");

ALTER TABLE "k8s_machines" ADD CONSTRAINT "k8s_machines_build_id_fkey" FOREIGN KEY ("build_id") REFERENCES "k8s_builds"("id") ON DELETE CASCADE ON UPDATE CASCADE;

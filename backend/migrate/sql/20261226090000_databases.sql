-- PostgreSQL databases for tenants, see docs/databases.md. All times are in UTC.

-- A cluster of the provider that serves databases. pool is the pool of a MetalLB
-- that others installed, and empty for that of ProxCenter. days is how far one can
-- go back, and keep_days how long backups outlive their database. The lets_…
-- columns and nat_addresses say what a tenant may choose to let in.
CREATE TABLE "database_platforms" (
    "id" TEXT NOT NULL,
    "cluster_id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "storage_class" TEXT NOT NULL,
    "pool" TEXT NOT NULL DEFAULT '',
    "target_id" TEXT NOT NULL,
    "versions" TEXT[] NOT NULL,
    "instances" INTEGER[] NOT NULL,
    "days" INTEGER NOT NULL,
    "keep_days" INTEGER NOT NULL,
    "lets_addresses" BOOLEAN NOT NULL DEFAULT false,
    "lets_networks" BOOLEAN NOT NULL DEFAULT false,
    "nat_addresses" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "created_by" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "database_platforms_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "database_platforms_cluster_id_key" ON "database_platforms"("cluster_id");

CREATE UNIQUE INDEX "database_platforms_name_key" ON "database_platforms"("name");

CREATE INDEX "database_platforms_target_id_idx" ON "database_platforms"("target_id");

CREATE TABLE "database_sizes" (
    "platform_id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "vcpus" INTEGER NOT NULL,
    "memory_mb" INTEGER NOT NULL,

    CONSTRAINT "database_sizes_pkey" PRIMARY KEY ("platform_id", "name")
);

-- How much of a platform a virtual datacenter may use. The last three count times
-- the instances.
CREATE TABLE "database_grants" (
    "platform_id" TEXT NOT NULL,
    "vdc_id" TEXT NOT NULL,
    "databases" INTEGER NOT NULL,
    "vcpus" INTEGER NOT NULL,
    "memory_mb" INTEGER NOT NULL,
    "storage_gb" INTEGER NOT NULL,

    CONSTRAINT "database_grants_pkey" PRIMARY KEY ("platform_id", "vdc_id")
);

CREATE INDEX "database_grants_vdc_id_idx" ON "database_grants"("vdc_id");

-- The namespace of a virtual datacenter in the cluster of a platform. It and the
-- databases describe what a cluster has now, so nothing points at them or out of
-- them: a restored configuration may not take them away.
CREATE TABLE "database_spaces" (
    "platform_id" TEXT NOT NULL,
    "vdc_id" TEXT NOT NULL,
    "cluster_id" TEXT NOT NULL,
    "namespace" TEXT NOT NULL,
    "uid" TEXT,

    CONSTRAINT "database_spaces_pkey" PRIMARY KEY ("platform_id", "vdc_id")
);

CREATE UNIQUE INDEX "database_spaces_cluster_id_namespace_key" ON "database_spaces"("cluster_id", "namespace");

-- object is the name in the cluster, and uid what Kubernetes gave it. spread says that
-- the instances stand on different Proxmox nodes, which is settled once, because a
-- change would restart them. has_room says that nodes were found for this size and
-- number of instances. Until then neither goes to the cluster. fits_… are the last ones
-- that nodes were found for, which the cluster has meanwhile. allowed_… is who may
-- connect: rows of public_ips and vdc_vnets, and everybody behind the addresses of the
-- platform. leaving_… is off that list, and may still get through until the filters in
-- the cluster are known to be new. ranges are the addresses of both, but for those of the
-- platform. No other tenant gets a network with one of them, also not when the row of the
-- network is gone. source_… is the database whose backup it began with,
-- its name in the cluster, and up to when. run_id is the last work on it, in k8s_runs,
-- and work the kind of that. ca is the authority that signs the certificate of the
-- database. problem is why the last work stopped, in words for the tenant. ready_at is
-- when it first served, and deleted_at when its deletion began. kept_until is set once
-- the database is gone and its backups are left. recover_from and recover_to are then
-- the times one can go back to. purged_at is when somebody asked to delete the backups
-- too: from then on some of them may be missing.
CREATE TABLE "databases" (
    "id" TEXT NOT NULL,
    "vdc_id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "platform_id" TEXT NOT NULL,
    "cluster_id" TEXT NOT NULL,
    "namespace" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "object" TEXT NOT NULL,
    "uid" TEXT,
    "image" TEXT NOT NULL,
    "size" TEXT NOT NULL,
    "vcpus" INTEGER NOT NULL,
    "memory_mb" INTEGER NOT NULL,
    "storage_gb" INTEGER NOT NULL,
    "storage_class" TEXT NOT NULL,
    "instances" INTEGER NOT NULL,
    "spread" BOOLEAN NOT NULL DEFAULT false,
    "has_room" BOOLEAN NOT NULL DEFAULT false,
    "fits_size" TEXT,
    "fits_vcpus" INTEGER,
    "fits_memory_mb" INTEGER,
    "fits_instances" INTEGER,
    "address" TEXT,
    "allowed_addresses" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "allowed_networks" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "allowed_shared" BOOLEAN NOT NULL DEFAULT false,
    "leaving_addresses" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "leaving_networks" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "leaving_shared" BOOLEAN NOT NULL DEFAULT false,
    "ranges" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "source_id" TEXT,
    "source_object" TEXT,
    "source_at" TIMESTAMP(3),
    "run_id" TEXT,
    "work" TEXT NOT NULL DEFAULT '',
    "ca" TEXT,
    "problem" TEXT NOT NULL DEFAULT '',
    "created_by" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL,
    "ready_at" TIMESTAMP(3),
    "deleted_at" TIMESTAMP(3),
    "kept_until" TIMESTAMP(3),
    "recover_from" TIMESTAMP(3),
    "recover_to" TIMESTAMP(3),
    "purged_at" TIMESTAMP(3),

    CONSTRAINT "databases_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "databases_vdc_id_name_key" ON "databases"("vdc_id", "name") WHERE "kept_until" IS NULL;

CREATE UNIQUE INDEX "databases_cluster_id_object_key" ON "databases"("cluster_id", "object");

CREATE UNIQUE INDEX "databases_cluster_id_address_key" ON "databases"("cluster_id", "address") WHERE "kept_until" IS NULL;

CREATE INDEX "databases_platform_id_idx" ON "databases"("platform_id");

ALTER TABLE "database_platforms" ADD CONSTRAINT "database_platforms_cluster_id_fkey" FOREIGN KEY ("cluster_id") REFERENCES "kubernetes_clusters"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "database_platforms" ADD CONSTRAINT "database_platforms_target_id_fkey" FOREIGN KEY ("target_id") REFERENCES "backup_targets"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "database_sizes" ADD CONSTRAINT "database_sizes_platform_id_fkey" FOREIGN KEY ("platform_id") REFERENCES "database_platforms"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "database_grants" ADD CONSTRAINT "database_grants_platform_id_fkey" FOREIGN KEY ("platform_id") REFERENCES "database_platforms"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "database_grants" ADD CONSTRAINT "database_grants_vdc_id_fkey" FOREIGN KEY ("vdc_id") REFERENCES "vdcs"("id") ON DELETE CASCADE ON UPDATE CASCADE;

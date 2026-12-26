-- Load balancers for tenants, see docs/load-balancers.md. All times are in UTC.
--
-- Rows go with their cluster or their virtual datacenter, because a restored
-- configuration replaces those. Until nothing of a balancer is left, nobody can delete
-- one: see backend/vdc/uses_balancers.go and backend/connections/remove.go.

-- What the provider says for a cluster. pool is a resource pool of the provider, and
-- network one of its networks with a way into the internet, on which the template is made.
-- paused is set after an import, until somebody has compared the rows with the machines.
CREATE TABLE "balancer_platforms" (
    "connection_id" TEXT NOT NULL,
    "offered" BOOLEAN NOT NULL,
    "nodes" TEXT[] NOT NULL,
    "storage" TEXT NOT NULL,
    "images" TEXT NOT NULL,
    "snippets" TEXT NOT NULL,
    "pool" TEXT NOT NULL,
    "first_number" INTEGER NOT NULL,
    "most" INTEGER NOT NULL,
    "network" JSONB NOT NULL,
    "apt_proxy" TEXT NOT NULL DEFAULT '',
    "paused" BOOLEAN NOT NULL DEFAULT false,
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "balancer_platforms_pkey" PRIMARY KEY ("connection_id"),
    CONSTRAINT "balancer_platforms_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- How many balancers a virtual datacenter may have, when that is not the number of its
-- cluster.
CREATE TABLE "balancer_limits" (
    "vdc_id" TEXT NOT NULL,
    "most" INTEGER NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "balancer_limits_pkey" PRIMARY KEY ("vdc_id"),
    CONSTRAINT "balancer_limits_vdc_id_fkey" FOREIGN KEY ("vdc_id") REFERENCES "vdcs"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- The machines that others are cloned from. One that is ours has the mark of its run in its
-- notes and the identifier uuid, which are stored before it is made. One of the provider is
-- never changed or deleted. shared says that every node reaches its disk. state is making,
-- ready or old: an old one goes once nothing needs it.
CREATE TABLE "balancer_templates" (
    "id" TEXT NOT NULL,
    "connection_id" TEXT NOT NULL,
    "node" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "name" TEXT NOT NULL,
    "ours" BOOLEAN NOT NULL,
    "run_id" TEXT NOT NULL DEFAULT '',
    "uuid" TEXT NOT NULL DEFAULT '',
    "shared" BOOLEAN NOT NULL DEFAULT false,
    "state" TEXT NOT NULL,
    "versions" JSONB NOT NULL DEFAULT '{}',
    "made_at" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "balancer_templates_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "balancer_templates_connection_id_fkey" FOREIGN KEY ("connection_id") REFERENCES "Connection"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE INDEX "balancer_templates_connection_id_idx" ON "balancer_templates"("connection_id");

-- listeners is what the tenant asked for, with the addresses of the targets when it was
-- saved, and changed the version in which that was. wanted stands for what the machines are to run, worked out from that, and is empty
-- until somebody has done so. The two private addresses are kept as long as the balancer,
-- also with one machine. public_ip_id is a row of public_ips. seen is what somebody saw
-- last, and run_id the last work on it, a row of k8s_runs. holder and beat are those of
-- the piece of work that has it at the moment.
CREATE TABLE "balancers" (
    "id" TEXT NOT NULL,
    "vdc_id" TEXT NOT NULL,
    "network_id" TEXT NOT NULL,
    "public_ip_id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "note" TEXT NOT NULL DEFAULT '',
    "size" TEXT NOT NULL,
    "machines" INTEGER NOT NULL,
    "listeners" JSONB NOT NULL,
    "version" INTEGER NOT NULL DEFAULT 1,
    "changed" INTEGER NOT NULL DEFAULT 1,
    "wanted" TEXT NOT NULL DEFAULT '',
    "address_a" TEXT NOT NULL DEFAULT '',
    "address_b" TEXT NOT NULL DEFAULT '',
    "mac_a" TEXT NOT NULL DEFAULT '',
    "mac_b" TEXT NOT NULL DEFAULT '',
    "state" TEXT NOT NULL,
    "problem" TEXT NOT NULL DEFAULT '',
    "seen" JSONB NOT NULL DEFAULT '{}',
    "run_id" TEXT NOT NULL DEFAULT '',
    "holder" TEXT NOT NULL DEFAULT '',
    "beat" TIMESTAMP(3),
    "checked_at" TIMESTAMP(3),
    "served_at" TIMESTAMP(3),
    "deleting_at" TIMESTAMP(3),
    "created_by" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "balancers_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "balancers_vdc_id_fkey" FOREIGN KEY ("vdc_id") REFERENCES "vdcs"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "balancers_network_id_fkey" FOREIGN KEY ("network_id") REFERENCES "vdc_vnets"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "balancers_vdc_id_name_key" ON "balancers"("vdc_id", "name");

CREATE UNIQUE INDEX "balancers_public_ip_id_key" ON "balancers"("public_ip_id");

CREATE INDEX "balancers_network_id_idx" ON "balancers"("network_id");

-- One machine stands at each of the two places, a and b. The mark in its notes has the ids
-- of the balancer and of this row, and is stored before the machine is made. Its
-- identifier uuid is stored before it starts. has and refused stand for what it runs, or
-- did not take, as wanted does above. runs is the SHA-256 that HAProxy tells, file and
-- alive are those of the files of HAProxy and keepalived on its disk, and ports are those
-- that its firewall lets in. old says that a new machine is to take its place.
-- There is no foreign key to the balancer: a restored configuration may not have it any
-- more, and what is known of a machine that is still there must not go with it.
CREATE TABLE "balancer_machines" (
    "id" TEXT NOT NULL,
    "balancer_id" TEXT NOT NULL,
    "place" TEXT NOT NULL,
    "connection_id" TEXT NOT NULL,
    "node" TEXT NOT NULL,
    "vmid" INTEGER NOT NULL,
    "name" TEXT NOT NULL,
    "uuid" TEXT NOT NULL DEFAULT '',
    "template_id" TEXT NOT NULL,
    "size" TEXT NOT NULL DEFAULT '',
    "state" TEXT NOT NULL,
    "old" BOOLEAN NOT NULL DEFAULT false,
    "has" TEXT NOT NULL DEFAULT '',
    "refused" TEXT NOT NULL DEFAULT '',
    "runs" TEXT NOT NULL DEFAULT '',
    "file" TEXT NOT NULL DEFAULT '',
    "alive" TEXT NOT NULL DEFAULT '',
    "ports" INTEGER[] NOT NULL DEFAULT '{}',
    "created_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "balancer_machines_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "balancer_machines_balancer_id_place_key" ON "balancer_machines"("balancer_id", "place");

-- A listener names a certificate by its identifier, and it is looked up together with the
-- virtual datacenter.
CREATE TABLE "balancer_certificates" (
    "id" TEXT NOT NULL,
    "vdc_id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "chain" TEXT NOT NULL,
    "key_enc" TEXT NOT NULL,
    "names" TEXT[] NOT NULL,
    "ends_at" TIMESTAMP(3) NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "balancer_certificates_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "balancer_certificates_vdc_id_fkey" FOREIGN KEY ("vdc_id") REFERENCES "vdcs"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "balancer_certificates_vdc_id_name_key" ON "balancer_certificates"("vdc_id", "name");

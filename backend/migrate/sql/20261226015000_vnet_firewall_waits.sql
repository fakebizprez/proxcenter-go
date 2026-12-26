-- Networks of virtual datacenters that must get their firewall and do not have it
-- yet, written by the Go server. See docs/network-guard.md. Proxmox takes the
-- switch only for a network that runs.
CREATE TABLE "vnet_firewall_waits" (
    "vnet_id" TEXT NOT NULL,

    CONSTRAINT "vnet_firewall_waits_pkey" PRIMARY KEY ("vnet_id")
);

ALTER TABLE "vnet_firewall_waits" ADD CONSTRAINT "vnet_firewall_waits_vnet_id_fkey" FOREIGN KEY ("vnet_id") REFERENCES "vdc_vnets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

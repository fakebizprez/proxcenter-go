package servertest

import (
	"net/url"

	"github.com/fakebizprez/proxcenter-go/harness"
)

// Room lets the cluster take the virtual datacenter "lab" of the tenant "acme":
// a pool, a zone, networks, and shared storages for its disks and discs. The
// machine "web" is in the pool.
func (c *Cluster) Room() {
	const task = "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:reloadnetworkall::root@pam!harness:"
	ceph := map[string]any{"storage": "ceph", "type": "rbd", "shared": 1, "content": "images,rootdir"}
	isos := map[string]any{"storage": "isos", "type": "nfs", "shared": 1, "content": "iso"}
	for call, answer := range map[string]any{
		"POST /pools":                               nil,
		"GET /pools/vdc-acme-lab":                   map[string]any{"poolid": "vdc-acme-lab", "members": []any{}},
		"POST /cluster/sdn/zones":                   nil,
		"PUT /cluster/sdn":                          task,
		"GET /nodes/pve1/tasks/" + task + "/status": map[string]any{"status": "stopped", "exitstatus": "OK"},
		"GET /storage":                              []any{isos, ceph},
		"GET /storage/ceph":                         ceph,
		"GET /storage/isos":                         isos,
		"GET /cluster/ha/resources":                 []any{},
		"GET /cluster/replication":                  []any{},
		"GET /nodes/pve1/qemu/100/config":           map[string]any{"name": "web", "cores": 4, "memory": "4096", "scsi0": "ceph:vm-100-disk-0,size=32G", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0"},
		"GET /nodes/pve1/qemu/100/snapshot":         []any{map[string]any{"name": "current"}},
		"GET /cluster/sdn/zones":                    []any{},
		"GET /cluster/sdn/vnets":                    []any{},
		"GET /cluster/resources": []any{
			map[string]any{"id": "qemu/100", "type": "qemu", "vmid": 100, "name": "web", "node": "pve1", "status": "running", "pool": "vdc-acme-lab", "maxcpu": 4, "maxmem": 4 << 30, "maxdisk": 32 << 30},
			map[string]any{"id": "node/pve1", "type": "node", "node": "pve1", "status": "online", "maxcpu": 16, "maxmem": 64 << 30, "cpu": 0.1, "mem": 16 << 30},
			map[string]any{"id": "node/pve2", "type": "node", "node": "pve2", "status": "online", "maxcpu": 16, "maxmem": 64 << 30, "cpu": 0.1, "mem": 16 << 30},
			map[string]any{"id": "storage/pve1/ceph", "type": "storage", "node": "pve1", "storage": "ceph", "status": "available", "plugintype": "rbd", "content": "images,rootdir", "shared": 1, "disk": 1 << 40, "maxdisk": 4 << 40},
			map[string]any{"id": "storage/pve1/isos", "type": "storage", "node": "pve1", "storage": "isos", "status": "available", "plugintype": "nfs", "content": "iso", "shared": 1, "disk": 1 << 30, "maxdisk": 100 << 30},
		},
		// The server chooses the names of networks.
		"POST /cluster/sdn/vnets": harness.PVEReply(func(form url.Values) any {
			path := "/cluster/sdn/vnets/" + form.Get("vnet")
			c.Answer("GET "+path, map[string]any{"vnet": form.Get("vnet"), "zone": form.Get("zone")})
			for _, call := range []string{"PUT " + path, "DELETE " + path, "PUT " + path + "/firewall/options"} {
				c.Answer(call, nil)
			}
			return nil
		}),
	} {
		c.Answer(call, answer)
	}
}

// Graphics puts a graphics card into the first node. A guest that gets it has it until it is taken away.
func (c *Cluster) Graphics() {
	card := map[string]any{"id": "0000:01:00.0", "class": "0x030000", "vendor": "0x10de", "device": "0x2204", "vendor_name": "NVIDIA Corporation", "device_name": "GeForce RTX 3090", "iommugroup": 7}
	c.Answer("GET /nodes/pve1/hardware/pci", []any{card})
	c.Answer("GET /nodes/pve2/hardware/pci", []any{})
	c.Answer("GET /cluster/mapping/pci", []any{})
	c.Answer("GET /nodes/pve1/qemu/100/pending", []any{map[string]any{"key": "name", "value": "web"}})
	c.Answer("GET /nodes/pve1/qemu/100/status/current", map[string]any{"status": "running", "vmid": 100})
	c.Answer("POST /cluster/mapping/pci", harness.PVEReply(func(form url.Values) any {
		c.Answer("GET /cluster/mapping/pci", []any{map[string]any{"id": form.Get("id"), "map": form["map"]}})
		return nil
	}))
	configure := harness.PVEReply(func(form url.Values) any {
		config := map[string]any{"name": "web", "cores": 4, "memory": "4096"}
		rows := []any{map[string]any{"key": "name", "value": "web"}}
		if v := form.Get("hostpci0"); v != "" {
			config["hostpci0"] = v
			rows = append(rows, map[string]any{"key": "hostpci0", "value": v})
		}
		c.Answer("GET /nodes/pve1/qemu/100/config", config)
		c.Answer("GET /nodes/pve1/qemu/100/pending", rows)
		return nil
	})
	c.Answer("PUT /nodes/pve1/qemu/100/config", configure)
	c.Answer("POST /nodes/pve1/qemu/100/config", configure)
}

package servertest

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// Balancing is a server that knows the cluster "lab", where load balancers can be made:
// with two nodes that let somebody in over SSH, and storages for their template. Nothing
// is set yet. The tenant "Acme" has the virtual datacenter "Shop" (v1) there, with the
// network "front", the machine web (105), and the pool "main" of public addresses.
type Balancing struct {
	*httptest.Server
	DB  *pgxpool.Pool
	Lab *lab.Cluster
	// Offline says that new machines do not reach the internet, so they get no packages.
	Offline atomic.Bool

	kit *api.Kit
}

// StartBalancing starts one.
func StartBalancing(t *testing.T) *Balancing {
	t.Helper()
	marked.Every, publicips.Taking = time.Millisecond, time.Millisecond
	out, k := startKit(t, nil)
	b := &Balancing{Server: out, DB: k.DB, Lab: lab.New(t, "pve1", nil), kit: k}
	nodes := []string{"pve1", "pve2"}
	b.Lab.AddNode("pve2")
	b.Lab.Firewall(true)
	b.Lab.Storage("local", map[string]any{"type": "dir", "path": "/var/lib/vz", "content": "import,snippets"})
	b.Lab.Pools("vdc-acme-shop")
	b.Lab.Stage("zones", "z", map[string]any{"type": "vxlan"})
	b.Lab.Stage("vnets", "front", map[string]any{"type": "vnet", "zone": "z", "tag": 1})
	b.Lab.Settle()
	for _, node := range nodes {
		b.Lab.Wire(node, map[string]any{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2", "bridge_vlan_aware": 1}, map[string]any{"iface": "eno2", "type": "eth"})
	}
	b.Lab.Put(105, lab.Guest{Kind: "qemu", Status: "running", Pool: "vdc-acme-shop", Config: map[string]any{"name": "web", "smbios1": "uuid=web", "net0": "virtio=BC:24:11:00:01:05,bridge=front,firewall=1"}})
	apitest.Connect(t, k, "lab", b.Lab.URL, lab.Token)
	b.snippets(t, func(answer func(node, line, input string) (string, string, uint32)) {
		k8stest.NodeShells(t, k, "lab", nodes, answer)
	})
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v1', 'acme', 'lab', 'Shop', 'shop', 'vdc-acme-shop', 'z')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('front', 'v1', 'front', 'Front', 1)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s', 'front', '10.0.0.0/24', '10.0.0.1')`,
		`INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid) VALUES ('web', 'v1', 's', 'front', 'lab', '10.0.0.11', 167772171, 'BC:24:11:00:01:05', 105)`,
		`INSERT INTO public_ip_pools (id, name, connection_id, network, bridge, tag, cidr, gateway, first, last, rest_hours, looked_at, created_at, updated_at) VALUES ('main', 'Main', 'lab', 'vmbr1', 'vmbr1', 200, '203.0.113.0/24', '203.0.113.1', '203.0.113.10', '203.0.113.30', 24, now() AT TIME ZONE 'UTC', now(), now())`,
		`INSERT INTO public_ip_grants (pool_id, vdc_id, most, created_at, updated_at) VALUES ('main', 'v1', 4, now(), now())`)
	return b
}

// Offers does what a person does first on the page: it sets the cluster and makes a template
// for each node.
func (b *Balancing) Offers(t *testing.T) {
	t.Helper()
	b.Lab.Pools("vdc-acme-shop", "pxc-balancers")
	apitest.Exec(t, b.kit, `INSERT INTO balancer_platforms (connection_id, offered, nodes, storage, images, snippets, pool, first_number, most, network, created_at, updated_at) VALUES ('lab', true, '{pve1,pve2}', 'disks', 'local', 'local', 'pxc-balancers', 9000, 3, '{"bridge": "vmbr0"}', now(), now())`)
	for i, node := range []string{"pve1", "pve2"} {
		vmid := 9000 + i
		b.Lab.Put(vmid, lab.Guest{Kind: "qemu", Node: node, Pool: "pxc-balancers", Inside: &lab.Inside{Sealed: true}, Config: map[string]any{"name": "pxc-balancer-template", "template": 1, "smbios1": fmt.Sprint("uuid=t", vmid), "agent": "enabled=1",
			"scsi0": fmt.Sprintf("disks:base-%d-disk-0,size=8G", vmid), "ide2": fmt.Sprintf("disks:vm-%d-cloudinit,media=cdrom", vmid)}})
		apitest.Exec(t, b.kit, fmt.Sprintf(`INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, uuid, state, made_at, created_at) VALUES ('%[1]s', 'lab', '%[1]s', %[2]d, 'pxc-balancer-template', true, 't%[2]d', 'ready', now(), now())`, node, vmid))
	}
}

// Bare connects one more cluster, which has a storage for disks and nothing else.
func (b *Balancing) Bare(t *testing.T, name string) {
	t.Helper()
	apitest.Connect(t, b.kit, name, lab.New(t, "bare1", nil).URL, lab.Token)
}

// snippets plays the folder for snippets on the nodes. A new machine gets the packages
// that its file for the first start asks for, when it reaches the internet.
func (b *Balancing) snippets(t *testing.T, shells func(answer func(node, line, input string) (string, string, uint32))) {
	t.Helper()
	var mu sync.Mutex
	files := map[string]string{}
	shells(func(node, line, input string) (string, string, uint32) {
		mu.Lock()
		defer mu.Unlock()
		file := strings.TrimSuffix(line[strings.LastIndex(line, "/")+1:], "'")
		switch {
		case strings.Contains(line, "hostname"):
			return node + "\n", "", 0
		case strings.HasPrefix(line, "sh -c 'umask 077; cat > \"$1\"' pxc-snippet '"):
			files[file] = input
		case strings.HasPrefix(line, "rm -f '"):
			delete(files, file)
		default:
			return "", "the stand-in does not know this command", 127
		}
		return "", "", 0
	})
	b.Lab.Fresh = func(_ int, config map[string]any) *lab.Inside {
		mu.Lock()
		defer mu.Unlock()
		name, _ := strings.CutPrefix(fmt.Sprint(config["cicustom"]), "vendor=local:snippets/")
		if b.Offline.Load() || !strings.Contains(files[name], "  - qemu-guest-agent\n") {
			return nil
		}
		return &lab.Inside{}
	}
}

// Order is what a member of Acme sends to have a load balancer in Shop: one or two
// machines, and HTTP for everybody to the machine web.
func (b *Balancing) Order(name string, machines int) map[string]any {
	return map[string]any{"name": name, "networkId": "front", "publicPool": "main", "machines": machines, "size": "small",
		"listeners": []any{map[string]any{"port": 80, "protocol": "http", "sources": []string{"0.0.0.0/0"}, "targets": []any{map[string]any{"vmid": 105, "port": 8080}}}}}
}

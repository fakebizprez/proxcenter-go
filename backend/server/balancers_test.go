package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// The machines of balancers are the provider's. A tenant finds them nowhere: in no route
// that reads, in no console, and not in what it uses. The routes are all of the server, so
// one that comes later is asked too.
func TestNothingShows(t *testing.T) {
	marked.Every, publicips.Taking = time.Millisecond, time.Millisecond
	env := map[string]string{"APP_SECRET": "unit-secret", "NEXTAUTH_SECRET": "unit-secret", "PROXCENTER_DATA_DIR": t.TempDir()}
	db := pgtest.New(t)
	s, err := New(Config{Getenv: func(k string) string { return env[k] }}, db, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Run(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	k := s.Kit()
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	c := lab.New(t, "pve1", nil)
	c.AddNode("pve2")
	c.Firewall(true)
	for _, node := range []string{"pve1", "pve2"} {
		c.Wire(node, map[string]any{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2", "bridge_vlan_aware": 1})
	}
	c.Stage("zones", "z1", map[string]any{"type": "vxlan"})
	c.Stage("vnets", "front", map[string]any{"type": "vnet", "zone": "z1", "tag": 1})
	c.Settle()
	c.Pools("vdc-acme-shop", "pxc-balancers")
	c.Storage("local", map[string]any{"type": "dir", "path": "/var/lib/vz", "content": "import,snippets"})
	c.Put(105, lab.Guest{Kind: "qemu", Pool: "vdc-acme-shop", Status: "running", Config: map[string]any{"name": "web-105", "smbios1": "uuid=aa", "cores": 1, "memory": 512, "net0": "virtio=BC:24:11:00:01:05,bridge=front,firewall=1", "scsi0": "disks:vm-105-disk-0,size=4G"}})
	apitest.Connect(t, k, "c1", c.URL, lab.Token)
	statements := []string{
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v1', 'acme', 'c1', 'Shop', 'shop', 'vdc-acme-shop', 'z1')`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n1', 'v1', 'pve1'), ('n2', 'v1', 'pve2')`,
		`INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('s1', 'v1', 'disks')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('front', 'v1', 'front', 'Front', 1)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s-front', 'front', '10.0.0.0/24', '10.0.0.1')`,
		`INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid) VALUES ('i', 'v1', 's-front', 'front', 'c1', '10.0.0.11', 167772171, 'BC:24:11:00:01:05', 105)`,
	}
	for user, on := range map[string][2]string{"root": {"default", "role_super_admin"}, "ann": {"acme", "role_tenant_admin"}} {
		statements = append(statements, fmt.Sprintf(`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('%s', '%[1]s@example.test', 'user', now(), now())`, user),
			fmt.Sprintf(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('%s', '%s', true, now())`, user, on[0]),
			fmt.Sprintf(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('%s', '%[1]s', '%s', 'global', '%s', now())`, user, on[1], on[0]))
	}
	for i, node := range []string{"pve1", "pve2"} {
		vmid := 9000 + i
		c.Put(vmid, lab.Guest{Kind: "qemu", Node: node, Pool: "pxc-balancers", Inside: &lab.Inside{Sealed: true}, Config: map[string]any{"name": "pxc-balancer-template", "template": 1, "smbios1": fmt.Sprint("uuid=t", vmid), "agent": "enabled=1",
			"scsi0": "disks:base-0-disk-0,size=8G", "ide2": "disks:vm-0-cloudinit,media=cdrom"}})
		statements = append(statements, fmt.Sprintf(`INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, uuid, state, made_at, created_at) VALUES ('%s', 'c1', '%[1]s', %d, 'x', true, 't%[2]d', 'ready', now(), now())`, node, vmid))
	}
	apitest.Exec(t, k, statements...)

	ask := func(user, method, path string, body any) (int, string) {
		t.Helper()
		raw := ""
		if body != nil {
			text, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			raw = string(text)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second) // some answers go on for ever
		defer cancel()
		r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(raw))
		r.AddCookie(apitest.SignIn(t, k, user))
		r.Header.Set("Origin", "http://"+r.Host)
		w := httptest.NewRecorder()
		k.Answer(w, r)
		return w.Code, w.Body.String()
	}
	want := func(status int, user, method, path string, body any) (out struct{ Data map[string]any }) {
		t.Helper()
		code, text := ask(user, method, path, body)
		if code != status {
			t.Fatalf("%s %s: %d %s", method, path, code, text)
		}
		_ = json.Unmarshal([]byte(text), &out)
		return out
	}
	type object = map[string]any
	want(200, "root", "PUT", "/api/v1/admin/balancer-platforms/c1", object{"offered": true, "nodes": []string{"pve1", "pve2"}, "storage": "disks", "images": "local", "snippets": "local", "pool": "pxc-balancers", "firstNumber": 9000, "most": 3, "network": object{"bridge": "vmbr0"}})
	pool := want(201, "root", "POST", "/api/v1/admin/public-ip-pools", object{"name": "Main", "connectionId": "c1", "network": "vmbr1", "vlan": 200, "cidr": "203.0.113.0/24", "gateway": "203.0.113.1", "first": "203.0.113.10", "last": "203.0.113.20"}).Data["id"].(string)
	want(200, "root", "PUT", "/api/v1/admin/public-ip-pools/"+pool+"/grants/v1", object{"most": 4})

	used := func() string {
		_, text := ask("ann", "GET", "/api/v1/vdcs", nil)
		var all struct {
			Data []struct{ Usage map[string]any }
		}
		if err := json.Unmarshal([]byte(text), &all); err != nil || len(all.Data) != 1 || len(all.Data[0].Usage) == 0 {
			t.Fatalf("what the vDC uses: %v %s", err, text)
		}
		delete(all.Data[0].Usage, "lastSyncedAt")
		return fmt.Sprint(all.Data[0].Usage)
	}
	before := used()
	id := want(202, "ann", "POST", "/api/v1/vdcs/v1/balancers", object{"name": "web", "networkId": "front", "publicPool": pool, "machines": 2, "size": "large",
		"listeners": []object{{"port": 80, "protocol": "http", "sources": []string{"0.0.0.0/0"}, "targets": []object{{"vmid": 105, "port": 8080}}}}}).Data["id"].(string)
	k8sruns.Of(k).Wait()
	if b := want(200, "ann", "GET", "/api/v1/vdcs/v1/balancers/"+id, nil).Data; b["state"] != "serving" {
		t.Fatalf("it is %v", b)
	}
	if after := used(); after != before {
		t.Errorf("the vDC used %s, and with a balancer %s", before, after)
	}

	secret := regexp.MustCompile(`pxc-balancer|\b900[0-3]\b|balancer-machine`)
	values := map[string][]string{"{id}": {"c1", "v1"}, "{node}": {"pve1", "pve2"}, "{type}": {"qemu"}, "{vmid}": {"105"}, "{balancer}": {id}, "{connection}": {"c1"}, "{connectionId}": {"c1"}, "{vnet}": {"front"}, "{storage}": {"disks"}}
	part := regexp.MustCompile(`\{[^}]+\}`)
	asked, read, found := 0, 0, 0
	for _, route := range k.ReadRoutes() {
		if strings.Contains(route, "/admin/") || strings.HasSuffix(route, "/stream") {
			continue
		}
		paths := []string{route}
		for _, name := range part.FindAllString(route, -1) {
			var next []string
			for _, path := range paths {
				for _, value := range append(slices.Clone(values[name]), map[bool][]string{true: {"x"}}[values[name] == nil]...) {
					next = append(next, strings.Replace(path, name, value, 1))
				}
			}
			paths = next
		}
		for _, path := range paths {
			asked++
			code, text := ask("ann", "GET", path+"?connectionId=c1&type=vm", nil)
			if code == http.StatusOK {
				read++
			}
			if word := secret.FindString(text); word != "" {
				t.Errorf("a tenant reads %q at %s: %.300s", word, path, text)
			}
			if _, text := ask("root", "GET", path+"?connectionId=c1&type=vm", nil); secret.MatchString(text) {
				found++
			}
		}
	}
	// The same search finds them for the provider, so it would find them here.
	if read < 60 || found < 5 {
		t.Errorf("of %d paths %d were read, and the provider found the machines at %d", asked, read, found)
	}

	// Nothing reaches a machine by its number.
	for _, vmid := range []int{9002, 9003} {
		at := fmt.Sprintf("/api/v1/connections/c1/guests/qemu/%s/%d", c.Guest(vmid).Node, vmid)
		for _, path := range []string{at + "/status", at + "/config", at + "/firewall/rules", at + "/snapshots", at + "/walls"} {
			if code, text := ask("ann", "GET", path, nil); code < 400 {
				t.Errorf("a tenant reads %s: %d %s", path, code, text)
			}
		}
		for _, path := range []string{at + "/console", at + "/stop", at + "/snapshots", at + "/clone"} {
			if code, text := ask("ann", "POST", path, object{"name": "x"}); code < 400 {
				t.Errorf("a tenant reaches %s: %d %s", path, code, text)
			}
		}
		if code, text := ask("ann", "DELETE", at, nil); code < 400 || c.Guest(vmid) == nil || c.Guest(vmid).Status != "running" {
			t.Errorf("a tenant deletes the machine %d: %d %s", vmid, code, text)
		}
	}
}

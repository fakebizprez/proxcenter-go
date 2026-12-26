package mcp

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/balancers"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/showback"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func init() {
	elsewhere["TestBalancerTools"] = []string{"create_balancer", "change_balancer", "delete_balancer"}
	marked.Every = time.Millisecond
}

// An agent makes a load balancer, changes it and deletes it, through the real routes. Each
// argument reaches its field. What it opens, and to whom, is in the question.
func TestBalancerTools(t *testing.T) {
	w := newWorld(t, publicips.Register, balancers.Register, showback.Register)
	w.one.Firewall(true)
	w.one.Wire("a", map[string]any{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2"})
	w.one.Stage("zones", "z1", map[string]any{"type": "vxlan"})
	w.one.Stage("vnets", "front", map[string]any{"type": "vnet", "zone": "z1", "tag": 1})
	w.one.Settle()
	w.one.Pools("p", "pxc-balancers")
	w.one.Storage("local", map[string]any{"type": "dir", "path": "/var/lib/vz", "content": "import,snippets"})
	w.one.Change(100, func(g *lab.Guest) { g.Config["net0"] = "virtio=BC:24:11:00:01:00,bridge=front" })
	w.one.Put(9000, lab.Guest{Kind: "qemu", Pool: "pxc-balancers", Inside: &lab.Inside{Sealed: true}, Config: map[string]any{"name": "t", "template": 1, "smbios1": "uuid=t", "agent": "enabled=1", "scsi0": "disks:base-0-disk-0,size=8G", "ide2": "disks:vm-0-cloudinit,media=cdrom"}})
	apitest.Exec(t, w.Kit, `UPDATE vdcs SET sdn_zone_name = 'z1' WHERE id = 'v'`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('front', 'v', 'front', 'Front', 1)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s-front', 'front', '10.0.0.0/24', '10.0.0.1')`,
		`INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid) VALUES ('i', 'v', 's-front', 'front', 'c1', '10.0.0.11', 167772171, 'BC:24:11:00:01:00', 100)`,
		`INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, uuid, state, made_at, created_at) VALUES ('t', 'c1', 'a', 9000, 't', true, 't', 'ready', now(), now())`,
		`INSERT INTO balancer_platforms (connection_id, offered, nodes, storage, images, snippets, pool, first_number, most, network, created_at, updated_at) VALUES ('c1', true, '{a}', 'disks', 'local', 'local', 'pxc-balancers', 9000, 3, '{"bridge": "vmbr0", "vlan": 0, "address": "", "gateway": "", "dns": []}', now(), now())`)
	root := func(status int, method, path, body string) string {
		t.Helper()
		r := apitest.Ask(t, w.Kit, "root", method, "/api/v1/admin/"+path, body)
		var out struct{ Data struct{ ID string } }
		if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil || r.Code != status {
			t.Fatalf("%s: %d %s", path, r.Code, r.Body)
		}
		return out.Data.ID
	}
	pool := root(201, "POST", "public-ip-pools", `{"name":"Main","connectionId":"c1","network":"vmbr1","vlan":200,"cidr":"203.0.113.0/24","gateway":"203.0.113.1","first":"203.0.113.10","last":"203.0.113.20","restHours":0}`)
	root(200, "PUT", "public-ip-pools/"+pool+"/grants/v", `{"most":4}`)

	id, secret := w.token("acme", "ann", nil, "balancers:write", "publicips:write")
	w.open(id, askDangerous)
	a := w.agent(secret)
	left := map[string]bool{}
	for _, name := range elsewhere["TestBalancerTools"] {
		allOf(find(name).args, name, left)
	}
	try := func(tool string, args map[string]any, asks string) map[string]any {
		t.Helper()
		usedOf(args, tool, left)
		q := question(t, w.use(a, tool, args))
		if q.Will != asks {
			t.Errorf("%s asks\n%s\nwant\n%s", tool, q.Will, asks)
		}
		args = maps.Clone(args)
		args["confirm"] = q.Confirm
		out := jsonOf(t, w.use(a, tool, args))
		k8sruns.Of(w.Kit).Wait()
		data, _ := out["data"].(map[string]any)
		return data
	}
	show := func(id any) map[string]any {
		t.Helper()
		return jsonOf(t, w.use(a, "get_balancer", map[string]any{"vdc": "v", "balancer": id}))["data"].(map[string]any)
	}
	check := map[string]any{"type": "http", "path": "/health", "host": "www.example.test", "every": 10, "fall": 2, "rise": 4}
	listener := func(more map[string]any) map[string]any {
		out := map[string]any{"port": 80, "protocol": "http", "sources": []any{"198.51.100.0/24"}, "targets": []any{map[string]any{"vmid": 100, "port": 8080, "weight": 3}}}
		maps.Copy(out, more)
		return out
	}

	first := listener(map[string]any{"check": check, "method": "leastconn", "limit": 100, "idleSeconds": 90})
	const opensFirst = `"port 80 (http) for 198.51.100.0/24, to web (100) at port 8080 with the weight 3; with 100 connections at most, 90 idle seconds, the method leastconn, a check of www.example.test /health every 10 seconds, down after 2 and up after 4"`
	made := try("create_balancer", map[string]any{"vdc": "v", "name": "web", "note": "the shop", "network": "front", "pool": pool, "machines": 1, "size": "small", "listeners": []any{first}, "request_id": "r"},
		`Make the load balancer "web" in the network Front (10.0.0.0/24), machines: 1, size: small. Its public address: a new one of the pool “Main”. What it opens there: [`+opensFirst+`]. Note: the shop. What it costs, from the moment it serves until it is deleted: no price is shown here.`)
	b := show(made["id"])
	if b["state"] != "serving" || b["note"] != "the shop" || !strings.Contains(fmt.Sprint(b["listeners"]), "idleSeconds:90 limit:100 method:leastconn") || !strings.Contains(fmt.Sprint(b["listeners"]), "path:/health rise:4") {
		var log string
		if err := w.DB.QueryRow(t.Context(), `SELECT string_agg(text, E'\n' ORDER BY number) FROM k8s_run_lines`).Scan(&log); err != nil {
			t.Fatal(err)
		}
		t.Fatalf("it is %v\n%s", b, log)
	}
	list := jsonOf(t, w.use(a, "list_balancers", map[string]any{"vdc": "v"}))
	if data := list["data"].(map[string]any); list["total"] != 1.0 || data["balancers"].([]any)[0].(map[string]any)["id"] != made["id"] || data["networks"] == nil {
		t.Errorf("the list is %v", list)
	}

	// One with an address that the virtual datacenter has already, and with a price.
	if r := apitest.Ask(t, w.Kit, "root", "PUT", "/api/v1/admin/showback/meters", `{"meters": [{"name": "balancer", "price": 0.004}]}`); r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if r := apitest.Ask(t, w.Kit, "root", "PUT", "/api/v1/admin/showback/tenants/acme", `{"shown": true, "since": "2020-01"}`); r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	own := jsonOf(t, w.use(a, "reserve_public_ip", map[string]any{"vdc": "v", "pool": pool, "request_id": "s"}))["data"].(map[string]any)["id"]
	other := try("create_balancer", map[string]any{"vdc": "v", "name": "two", "network": "front", "public_address": own, "machines": 1, "size": "small", "listeners": []any{}, "request_id": "t"},
		`Make the load balancer "two" in the network Front (10.0.0.0/24), machines: 1, size: small. Its public address: 203.0.113.11, which the virtual datacenter has already. What it opens there: ["nothing"]. Note: none. What it costs, from the moment it serves until it is deleted: 2.92 EUR for a month of 730 hours.`)
	if show(other["id"])["publicAddress"].(map[string]any)["id"] != own {
		t.Errorf("the second one is %v", other)
	}

	// A change of the listeners alone keeps the name and the note.
	had := b["listeners"].([]any)[0].(map[string]any)
	second := listener(map[string]any{"id": had["id"], "port": 443, "protocol": "tcp", "proxyProtocol": true, "targets": []any{map[string]any{"id": "1", "vmid": 100, "port": 8443}, map[string]any{"address": "10.0.0.20", "port": 443}}})
	third := map[string]any{"port": 80, "protocol": "http", "sources": []any{"0.0.0.0/0"}, "redirect": true}
	secure := listener(map[string]any{"port": 8443, "protocol": "https", "certificates": []any{"nobody has it"}})
	// Both tools have the same fields for a listener, so each field is tried with one of them.
	r := w.use(a, "change_balancer", map[string]any{"vdc": "v", "balancer": made["id"], "listeners": []any{secure}})
	usedOf(map[string]any{"listeners": []any{secure}}, "change_balancer", left)
	usedOf(map[string]any{"listeners": []any{secure, second, third, first}}, "create_balancer", left)
	usedOf(map[string]any{"listeners": []any{first}}, "change_balancer", left)
	if !r.IsError || !strings.Contains(textOf(r), "no such certificate") { // a person is not even asked
		t.Errorf("a certificate that is not there: %s", textOf(r))
	}
	try("change_balancer", map[string]any{"vdc": "v", "balancer": made["id"], "listeners": []any{second, third}},
		`Change the load balancer "web" at 203.0.113.10. Its name: as it is. Its note: as it is. What is open there now: [`+opensFirst+`]. What is open from then on: ["port 443 (tcp) for 198.51.100.0/24, to web (100) at port 8443, 10.0.0.20 at port 443; with a PROXY header for the targets","port 80 (http) for everybody, which sends them to HTTPS"].`)
	b = show(made["id"])
	if text := fmt.Sprint(b["listeners"]); b["name"] != "web" || b["note"] != "the shop" || b["state"] != "serving" || !strings.Contains(text, "proxyProtocol:true") || !strings.Contains(text, "redirect:true") || !strings.Contains(text, "address:10.0.0.20") {
		t.Errorf("then it is %v", b)
	}
	// And a new name keeps the listeners.
	try("change_balancer", map[string]any{"vdc": "v", "balancer": made["id"], "name": "shop", "note": ""}, `Change the load balancer "web" at 203.0.113.10. Its name: shop. Its note: as it is. What is open there now: as it stays. What is open from then on: as it is.`)
	if b = show(made["id"]); b["name"] != "shop" || b["note"] != "" || len(b["listeners"].([]any)) != 2 {
		t.Errorf("with a new name it is %v", b)
	}

	// Somebody changes it between the question and the answer.
	q := question(t, w.use(a, "delete_balancer", map[string]any{"vdc": "v", "balancer": made["id"]}))
	apitest.Exec(t, w.Kit, `UPDATE balancers SET version = version + 1`)
	if r := w.use(a, "delete_balancer", map[string]any{"vdc": "v", "balancer": made["id"], "confirm": q.Confirm}); !r.IsError || !strings.Contains(textOf(r), "Nothing was done") {
		t.Errorf("another one than was seen is deleted: %s", textOf(r))
	}
	try("delete_balancer", map[string]any{"vdc": "v", "balancer": made["id"]}, `Delete the load balancer "shop" at 203.0.113.10. Nobody reaches the guests behind it there any more. Its public address goes back, unless the virtual datacenter had it before.`)
	if r := w.use(a, "get_balancer", map[string]any{"vdc": "v", "balancer": made["id"]}); !r.IsError || !strings.HasPrefix(textOf(r), "HTTP 404") {
		t.Errorf("it is still there: %s", textOf(r))
	}
	if len(left) > 0 {
		t.Errorf("not tried: %v", slices.Sorted(maps.Keys(left)))
	}

	// Who may only read is offered no change.
	id, secret = w.token("acme", "ann", nil, "balancers:read")
	w.open(id, askDangerous)
	if got := names(t, w.agent(secret)); !slices.Equal(got, []string{"get_balancer", "list_balancers"}) {
		t.Errorf("a token that reads is offered %q", got)
	}
}

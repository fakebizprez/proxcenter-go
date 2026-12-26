package mcp

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func init() { elsewhere["TestWallTools"] = []string{"set_guest_walls"} }

// behindWalls is a world where the guests of acme are on a network whose addresses are
// managed, and the firewall of the cluster is on.
func behindWalls(t *testing.T) *world {
	t.Helper()
	w := newWorld(t, walls.Register)
	w.one.Firewall(true)
	w.one.NameServers("192.0.2.53")
	w.one.Change(100, func(g *lab.Guest) {
		g.Config["smbios1"], g.Config["net0"], g.Config["ipconfig0"] = "uuid=web", "virtio=BC:24:11:00:01:00,bridge=front,firewall=1", "ip=10.0.0.3/28,gw=10.0.0.1"
		delete(g.Config, "digest") // the stand-in makes one that changes with the configuration
	})
	apitest.Exec(t, w.Kit, `UPDATE vdcs SET sdn_zone_name = 'z' WHERE id = 'v'`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('n', 'v', 'front', 'Front', 1)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s', 'n', '10.0.0.0/28', '10.0.0.1')`)
	return w
}

// An agent changes the walls of a guest through the real route. The question names every
// change and what else takes effect, for whatever was asked and not only for switching the
// first protection on. Without an answer to it nothing happens.
func TestWallTools(t *testing.T) {
	w := behindWalls(t)
	id, secret := w.token("acme", "ann", nil, "walls:write")
	w.open(id, askDangerous)
	a := w.agent(secret)
	left := map[string]bool{}
	for _, name := range elsewhere["TestWallTools"] {
		allOf(find(name).args, name, left)
	}
	const web = "c1:qemu:a:100"
	rows := func() int {
		return w.count(`SELECT count(*) FROM audit_logs WHERE action = 'apitoken.write' OR action LIKE 'walls.%'`)
	}
	wall := func() map[string]any {
		t.Helper()
		return jsonOf(t, w.use(a, "get_guest_walls", map[string]any{"guest": web}))["data"].(map[string]any)
	}
	set := func(args map[string]any, asks string) map[string]any {
		t.Helper()
		args["guest"] = web
		usedOf(args, "set_guest_walls", left)
		was := rows()
		q := question(t, w.use(a, "set_guest_walls", args))
		if q.Will != asks {
			t.Errorf("asks\n%s\nwant\n%s", q.Will, asks)
		}
		if calls := w.one.Changes(); calls != nil || rows() != was {
			t.Fatalf("a question told Proxmox %v and left %d rows", calls, rows()-was)
		}
		args["confirm"] = q.Confirm
		r := w.use(a, "set_guest_walls", args)
		if !strings.HasPrefix(textOf(r), ofOthers+"\n") {
			t.Errorf("notes of others are not marked: %.200s", textOf(r))
		}
		return jsonOf(t, r)["data"].(map[string]any)
	}
	if data := wall(); data["state"] != "open" || data["name"] != "web" {
		t.Errorf("the walls are %v", data)
	}

	now := set(map[string]any{"own_addresses_only": true, "extra_addresses": []any{map[string]any{"card": "net0", "address": "10.0.0.9", "note": "shared"}}},
		`Change the walls of "web" (`+web+`). Held to its own addresses: yes. Extra addresses: [{"address":"10.0.0.9","card":"net0","note":"shared"}]. Outbound traffic blocked: no change asked for. Name servers: no change asked for. What it may reach all the same: no change asked for. `+
			`What is done: ["net0 may send only from 10.0.0.3, 10.0.0.9.","The firewall of the guest goes on. What comes in stays as open as it is.","The filter for addresses goes on."]. What else takes effect: [].`)
	if now["state"] != "held" || fmt.Sprint(now["spoofing"]) != "map[extra:[map[address:10.0.0.9 card:net0 note:shared]] on:true state:held]" {
		t.Errorf("held: %v", now)
	}
	if to := (lab.Packet{VMID: 100, From: "10.0.0.7", To: "192.0.2.1", Proto: "tcp", Port: 443}); w.one.Leaves(to) != lab.None {
		t.Error("it sends from an address of somebody else")
	}
	w.one.Changes()

	now = set(map[string]any{"block_outbound": true, "name_servers": []any{"192.0.2.7"}, "may_reach": []any{map[string]any{"to": "192.0.2.1", "proto": "tcp", "ports": "443", "note": "shop"}}},
		`Change the walls of "web" (`+web+`). Held to its own addresses: no change asked for. Extra addresses: no change asked for. Outbound traffic blocked: yes. Name servers: ["192.0.2.7"]. What it may reach all the same: [{"note":"shop","ports":"443","proto":"tcp","to":"192.0.2.1"}]. `+
			`What is done: ["The guest may ask the name server 192.0.2.7.","The guest may open connections to 192.0.2.1 with tcp port 443.","The guest opens no other connection by itself any more. What is open now stays open until it ends."]. What else takes effect: [].`)
	if out := now["outbound"].(map[string]any); out["blocked"] != true || fmt.Sprint(out["dns"]) != "[192.0.2.7]" || fmt.Sprint(out["allowed"]) != "[map[note:shop ports:443 proto:tcp to:192.0.2.1]]" {
		t.Errorf("blocked: %v", out)
	}
	for port, want := range map[int]lab.Firewalls{443: lab.All, 80: lab.None} {
		if got := w.one.Leaves(lab.Packet{VMID: 100, From: "10.0.0.3", To: "192.0.2.1", Proto: "tcp", Port: port}); got != want {
			t.Errorf("port %d leaves through %s", port, got)
		}
	}
	w.one.Changes()

	// What people typed in is lost with the switch, and the question names it.
	now = set(map[string]any{"block_outbound": false},
		`Change the walls of "web" (`+web+`). Held to its own addresses: no change asked for. Extra addresses: no change asked for. Outbound traffic blocked: no. Name servers: no change asked for. What it may reach all the same: no change asked for. `+
			`What is done: ["What the guest sends is not blocked any more.","The name servers that were typed in are forgotten: 192.0.2.7.","What the guest may reach all the same is forgotten: 192.0.2.1 with tcp port 443 (shop)."]. What else takes effect: [].`)
	if out := now["outbound"].(map[string]any); out["blocked"] != false || out["dns"] != nil || fmt.Sprint(out["allowed"]) != "[]" {
		t.Errorf("open again: %v", out)
	}
	if len(left) > 0 {
		t.Errorf("not tried: %v", slices.Sorted(maps.Keys(left)))
	}
	w.one.Changes()

	// Something changes between the question and the answer.
	args := map[string]any{"guest": web, "block_outbound": true}
	args["confirm"] = question(t, w.use(a, "set_guest_walls", args)).Confirm
	w.one.Change(100, func(g *lab.Guest) { g.Config["net0"] = "virtio=BC:24:11:00:01:09,bridge=front,firewall=1" })
	if r := w.use(a, "set_guest_walls", args); !r.IsError || !strings.Contains(textOf(r), "the target has changed") || w.one.Changes() != nil {
		t.Errorf("another card: %s", textOf(r))
	}
	// What the route refuses is refused before anybody is asked.
	if r := w.use(a, "set_guest_walls", map[string]any{"guest": web, "own_addresses_only": false}); !r.IsError || !strings.HasPrefix(textOf(r), "HTTP 403: Only your provider") {
		t.Errorf("a tenant switches it off: %s", textOf(r))
	}
	if r := w.use(a, "set_guest_walls", map[string]any{"guest": "c1:qemu:a:101", "own_addresses_only": true}); !r.IsError || !strings.HasPrefix(textOf(r), "HTTP 4") {
		t.Errorf("the guest of somebody else: %s", textOf(r))
	}

	// The provider may, and hears what is given up with it.
	id, secret = w.token("default", "root", nil, "walls:write")
	w.open(id, askDangerous)
	a = w.agent(secret)
	if now = set(map[string]any{"own_addresses_only": false},
		`Change the walls of "web" (`+web+`). Held to its own addresses: no. Extra addresses: no change asked for. Outbound traffic blocked: no change asked for. Name servers: no change asked for. What it may reach all the same: no change asked for. `+
			`What is done: ["net0 may send from every address again.","The firewall of the guest goes off, as it was before.","These extra addresses are given up: 10.0.0.9 at net0 (shared)."]. What else takes effect: [].`); fmt.Sprint(now["spoofing"]) != "map[extra:[] on:false state:open]" {
		t.Errorf("the provider switches it off: %v", now["spoofing"])
	}

	// Whoever reads guests sees their walls, and cannot change them.
	id, secret = w.token("acme", "ann", nil, "vms:read")
	w.open(id, askEvery)
	b := w.agent(secret)
	if r := w.use(b, "get_guest_walls", map[string]any{"guest": web}); r.IsError {
		t.Errorf("a token that reads: %s", textOf(r))
	}
	if _, err := b.CallTool(t.Context(), call("set_guest_walls", map[string]any{"guest": web, "own_addresses_only": true})); err == nil {
		t.Error("a token that reads changes walls")
	}
	if status, body := w.direct(secret, http.MethodGet, "/api/v1/connections/c1/guests/qemu/a/100/walls?outbound.blocked=true"); status != http.StatusForbidden {
		t.Errorf("a token that reads asks what an order would do: %d %s", status, body)
	}
}

// A rule that slept and takes effect with a wall is in the question, and the change runs
// only as it was shown.
func TestWallsSayWhatWakes(t *testing.T) {
	w := behindWalls(t)
	w.one.Wall(100, map[string]any{"enable": 0, "policy_in": "DROP"}, map[string]any{"type": "in", "action": "ACCEPT", "enable": 1, "source": "10.9.0.0/16", "proto": "tcp", "dport": "22"})
	id, secret := w.token("acme", "ann", nil, "walls:write")
	w.open(id, askDangerous)
	a := w.agent(secret)
	args := map[string]any{"guest": "c1:qemu:a:100", "block_outbound": true}
	q := question(t, w.use(a, "set_guest_walls", args))
	_, wakes, _ := strings.Cut(q.Will, "What else takes effect: ")
	if !strings.Contains(wakes, "policy for what comes in is DROP") || !strings.Contains(wakes, "10.9.0.0/16") {
		t.Errorf("asks %s", q.Will)
	}
	args["confirm"] = q.Confirm
	if data := jsonOf(t, w.use(a, "set_guest_walls", args))["data"].(map[string]any); data["outbound"].(map[string]any)["blocked"] != true {
		t.Errorf("it is %v", data)
	}

	// So is one that goes on to let something out.
	delete(args, "confirm")
	args["block_outbound"] = false
	args["confirm"] = question(t, w.use(a, "set_guest_walls", args)).Confirm
	if r := w.use(a, "set_guest_walls", args); r.IsError {
		t.Fatal(textOf(r))
	}
	w.one.Wall(100, map[string]any{"enable": 1, "policy_in": "ACCEPT"}, map[string]any{"type": "out", "action": "ACCEPT", "enable": 1, "dest": "198.51.100.0/24", "proto": "tcp", "dport": "443"})
	args = map[string]any{"guest": "c1:qemu:a:100", "block_outbound": true}
	q = question(t, w.use(a, "set_guest_walls", args))
	if !strings.Contains(q.Will, `"What rules of people let out still goes out: “out ACCEPT to 198.51.100.0/24 tcp port 443”."]`) {
		t.Errorf("asks %s", q.Will)
	}
	args["confirm"] = q.Confirm
	if r := w.use(a, "set_guest_walls", args); r.IsError {
		t.Fatal(textOf(r))
	}
	for to, want := range map[string]lab.Firewalls{"198.51.100.9": lab.All, "192.0.2.1": lab.None} {
		if got := w.one.Leaves(lab.Packet{VMID: 100, From: "10.0.0.3", To: to, Proto: "tcp", Port: 443}); got != want {
			t.Errorf("what goes to %s leaves through %s", to, got)
		}
	}
}

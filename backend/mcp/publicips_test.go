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
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func init() {
	elsewhere["TestPublicIPTools"] = []string{"reserve_public_ip", "assign_public_ip", "take_off_public_ip", "release_public_ip"}
	publicips.Taking, publicips.Settling = time.Millisecond, time.Millisecond
}

// An agent takes a public address, puts it on a guest with an open port, takes it off and
// gives it back, through the real routes. Each argument reaches its field, and what lets
// somebody in or takes something away is asked first.
func TestPublicIPTools(t *testing.T) {
	w := newWorld(t, publicips.Register)
	w.one.Firewall(true)
	w.one.Wire("a", map[string]any{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2"})
	w.one.Settle()
	w.one.Change(100, func(g *lab.Guest) {
		g.Config["smbios1"], g.Config["net0"] = "uuid=web", "virtio=BC:24:11:00:01:00,bridge=front"
		delete(g.Config, "digest") // the stand-in makes one that changes with the configuration
	})
	var pool struct{ Data struct{ ID string } }
	made := apitest.Ask(t, w.Kit, "root", "POST", "/api/v1/admin/public-ip-pools", `{"name":"Main","connectionId":"c1","network":"vmbr1","vlan":200,"cidr":"203.0.113.0/24","gateway":"203.0.113.1","first":"203.0.113.10","last":"203.0.113.20","restHours":0}`)
	if err := json.Unmarshal(made.Body.Bytes(), &pool); err != nil || made.Code != 201 {
		t.Fatalf("%d %s", made.Code, made.Body)
	}
	if r := apitest.Ask(t, w.Kit, "root", "PUT", "/api/v1/admin/public-ip-pools/"+pool.Data.ID+"/grants/v", `{"most":2}`); r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	id, secret := w.token("acme", "ann", nil, "publicips:write", "vms:write")
	w.open(id, askDangerous)
	a := w.agent(secret)
	left := map[string]bool{}
	for _, name := range elsewhere["TestPublicIPTools"] {
		allOf(find(name).args, name, left)
	}
	try := func(tool string, args map[string]any, asks string) map[string]any {
		t.Helper()
		usedOf(args, tool, left)
		if asks != "" {
			q := question(t, w.use(a, tool, args))
			if q.Will != asks {
				t.Errorf("%s asks\n%s\nwant\n%s", tool, q.Will, asks)
			}
			args["confirm"] = q.Confirm
		}
		return jsonOf(t, w.use(a, tool, args))
	}
	address := func(state string) map[string]any {
		t.Helper()
		for range 1000 {
			data := jsonOf(t, w.use(a, "list_public_ips", map[string]any{"vdc": "v"}))["data"].(map[string]any)
			for _, one := range data["addresses"].([]any) {
				if one := one.(map[string]any); one["state"] == state {
					return one
				}
			}
			if state == "" && len(data["addresses"].([]any)) == 0 {
				return nil
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("no address is %s", state)
		return nil
	}

	try("reserve_public_ip", map[string]any{"vdc": "v", "pool": pool.Data.ID, "wish": "203.0.113.12", "note": "the shop", "request_id": "r"}, "")
	taken := address("held")
	if taken["address"] != "203.0.113.12" || taken["note"] != "the shop" {
		t.Errorf("the address is %v", taken)
	}
	which := map[string]any{"vdc": "v", "address": taken["id"]}
	with := func(more map[string]any) map[string]any { out := maps.Clone(which); maps.Copy(out, more); return out }
	open := []any{map[string]any{"proto": "tcp", "ports": "443", "from": "198.51.100.0/24", "note": "customers"}}
	try("assign_public_ip", with(map[string]any{"type": "qemu", "number": 100, "way_out": "own", "open": open}),
		`Put the public address 203.0.113.12 on the guest "web" (qemu 100), with this way out: own. The internet can reach there: [{"from":"198.51.100.0/24","note":"customers","ports":"443","proto":"tcp"}]. What else happens: ["BY_HAND","FIREWALL_GOES_ON"]. What wakes up in its firewall: [].`)
	if on := address("attached"); on["way"] != "own" || on["guest"] != "web" || fmt.Sprint(on["open"]) != "[map[from:198.51.100.0/24 note:customers ports:443 proto:tcp]]" {
		t.Errorf("on its guest it is %v", on)
	}
	if rules := w.one.Rules(100); !slices.Contains(rules, "in ACCEPT 198.51.100.0/24 tcp 443 [pc-public] customers") {
		t.Errorf("the guest has the rules %q", rules)
	}
	if r := w.use(a, "release_public_ip", with(map[string]any{"confirm": question(t, w.use(a, "release_public_ip", which)).Confirm})); !r.IsError || !strings.Contains(textOf(r), "Take it off first") {
		t.Errorf("an address on a guest is given back: %s", textOf(r))
	}
	try("take_off_public_ip", with(nil), `Take the public address 203.0.113.12 off the guest "web". Nobody reaches it there any more.`)
	address("held")
	try("release_public_ip", with(nil), `Give the public address 203.0.113.12 back. Somebody else can get it after its rest.`)
	address("")
	if len(left) > 0 {
		t.Errorf("not tried: %v", slices.Sorted(maps.Keys(left)))
	}

	// Without the scope for guests an agent cannot put one on a guest.
	id, secret = w.token("acme", "ann", nil, "publicips:write")
	w.open(id, askDangerous)
	b := w.agent(secret)
	other := jsonOf(t, w.use(b, "reserve_public_ip", map[string]any{"vdc": "v", "pool": pool.Data.ID, "request_id": "s"}))["data"].(map[string]any)
	if r := w.use(b, "assign_public_ip", map[string]any{"vdc": "v", "address": other["id"], "type": "qemu", "number": 100, "way_out": "own"}); !r.IsError || !strings.HasPrefix(textOf(r), "HTTP 403") {
		t.Errorf("without vms:write: %s", textOf(r))
	}
}

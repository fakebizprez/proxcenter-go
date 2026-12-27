package balancers

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// moves gives a card another address, as whoever gives out addresses does.
func (s *stage) moves(mac, address string) {
	s.Helper()
	s.exec(`UPDATE vdc_ipam_allocations SET ip = '`+address+`', ip_int = ip_int + 100 WHERE mac = '`+mac+`'`, `UPDATE balancers SET checked_at = checked_at - interval '1 hour'`)
}

// servers returns the lines for targets that HAProxy of a machine runs with.
func (s *stage) servers(vmid int) (out []string) {
	for line := range strings.Lines(s.loaded(vmid)) {
		if f := strings.Fields(line); len(f) > 2 && f[0] == "server" {
			out = append(out, f[1]+" "+f[2])
		}
	}
	return out
}

// The configuration follows a guest that a person chose: its new address, and its end. A
// listener without a target stays, and answers nobody.
func TestFollowsTargets(t *testing.T) {
	s := newStage(t)
	b := s.make(asked(s.opens(), object{"listeners": []object{door(object{"targets": []object{{"vmid": 105, "port": 8080}, {"address": "10.0.0.12", "port": 8080}}})}}))
	id, at := b.text("id"), s.machines(b.text("id"))
	holder := s.lab.Holders("203.0.113.10")[0]
	now := func(what string, want ...string) (targets []any) {
		t.Helper()
		s.lab.Changes()
		s.job()
		for _, vmid := range at {
			if got := s.servers(vmid); !slices.Equal(got, want) || !strings.Contains(s.loaded(vmid), "bind 203.0.113.10:80\n") || s.comes(vmid, "net1", outside, "tcp", 80) != "ACCEPT" {
				t.Errorf("%s: %d has %q", what, vmid, got)
			}
		}
		b := s.want(200, "ann", "GET", mine+"/"+id, nil)
		if b.text("state") != "serving" || b.body["version"] != 1.0 {
			t.Errorf("%s: it is %s", what, b.Body)
		}
		return b.body["listeners"].([]any)[0].(object)["targets"].([]any)
	}
	how := func(target any) string {
		o := target.(object)
		return fmt.Sprint(o["address"], " ", o["state"], " ", o["why"])
	}

	s.moves(webMAC, "10.0.0.30")
	targets := now("another address", "t1 10.0.0.30:8080", "t2 10.0.0.12:8080")
	s.equal("the guest with another address", how(targets[0]), "10.0.0.30 up ")
	if got := s.applied(); len(got) != 2 || got[1] != fmt.Sprint(holder) {
		t.Errorf("%d has the address, and the change went to %q", holder, got)
	}
	if targets = now("nothing new", "t1 10.0.0.30:8080", "t2 10.0.0.12:8080"); len(s.applied()) != 0 {
		t.Error("the same was sent once more")
	}

	// While nobody can say which guests there are, all stays.
	s.lab.Trouble = trouble("GET", "/cluster/resources", &lab.Trouble{Status: 500, Message: "no"})
	s.moves(webMAC, "10.0.0.31")
	s.lab.Changes()
	if err := s.pass(); err == nil || len(s.applied()) != 0 {
		t.Errorf("without a list of the guests: %v", err)
	}
	s.lab.Trouble = nil

	// Another machine has the number now. It is not the one that a person chose.
	s.lab.Change(105, func(g *lab.Guest) { g.Config["net0"] = "virtio=" + otherMAC + ",bridge=front" })
	targets = now("another guest", "t2 10.0.0.12:8080")
	s.equal("the guest that is gone", how(targets[0]), "10.0.0.31 down is not in this network any more")
	s.equal("the other target", how(targets[1]), "10.0.0.12 up ")
	s.lab.Drop(105)
	now("no guest", "t2 10.0.0.12:8080")
	s.gives("front", "v1", "10.0.0.12", "BC:24:11:00:01:99", 0)
	targets = now("no target")
	s.equal("an address that belongs to somebody", how(targets[1]), "10.0.0.12 down belongs to somebody else now")

	s.machine(105, "vdc-acme-shop", "front", webMAC)
	s.exec(`DELETE FROM vdc_ipam_allocations WHERE mac = 'BC:24:11:00:01:99'`)
	targets = now("both are back", "t1 10.0.0.31:8080", "t2 10.0.0.12:8080")
	s.equal("the guest that is back", how(targets[0]), "10.0.0.31 up ")

	// The account lost its right to see it, and Proxmox then leaves it out of the list.
	s.lab.Change(105, func(g *lab.Guest) { g.Hidden = true })
	targets = now("a guest that nobody may see", "t1 10.0.0.31:8080", "t2 10.0.0.12:8080")
	s.equal("the guest that nobody may see", how(targets[0]), "10.0.0.31 up ")
	s.lab.Trouble = trouble("GET", "/cluster/nextid", &lab.Trouble{Status: 500, Message: "no"})
	now("nobody knows whether it is there", "t1 10.0.0.31:8080", "t2 10.0.0.12:8080")
	s.lab.Trouble = nil
	s.lab.Drop(105)
	now("it is gone for certain", "t2 10.0.0.12:8080")
	s.machine(105, "vdc-acme-shop", "front", webMAC)
	now("it is back once more", "t1 10.0.0.31:8080", "t2 10.0.0.12:8080")
	s.lab.GivesNumbers(lab.NextID{Enforce: true, Unique: true})
	s.lab.Drop(105)
	now("it is gone, and nobody gets its number any more", "t2 10.0.0.12:8080")
}

// What nobody asked for is shown, and nothing is done about it.
func TestOnlyShows(t *testing.T) {
	for name, tt := range map[string]struct {
		spoil          func(s *stage, holder, other int)
		state, problem string // what the tenant reads
		how            string // what the provider reads about the machine
		holds          int
	}{
		"a machine that is off": {func(s *stage, _, other int) { s.lab.Change(other, func(g *lab.Guest) { g.Status = "stopped" }) }, "degraded", "One of its two machines", "off false It is stopped", 1},
		"both are off": {func(s *stage, a, b int) {
			for _, vmid := range []int{a, b} {
				s.lab.Change(vmid, func(g *lab.Guest) { g.Status = "stopped" })
			}
		}, "down", "It does not serve", "off false It is stopped", 0},
		"a machine that is gone": {func(s *stage, _, other int) { s.lab.Drop(other) }, "degraded", "One of its two machines", "missing false Nobody has this number", 1},
		"a file of HAProxy": {func(s *stage, _, other int) {
			s.lab.Open(other, func(in *lab.Inside) { in.Files["/etc/haproxy/haproxy.cfg"] += "\n# by hand\n" })
		}, "serving", "by hand", "serves true Somebody has changed the file of HAProxy", 1},
		"another file that is loaded": {func(s *stage, _, other int) {
			s.lab.Open(other, func(in *lab.Inside) {
				in.Loaded = regexp.MustCompile(`pxc-[0-9a-f]{4}`).ReplaceAllString(in.Loaded, "pxc-0000")
			})
		}, "serving", "by hand", "serves true HAProxy runs another file than it was given", 1},
		"a file of keepalived": {func(s *stage, _, other int) {
			s.lab.Open(other, func(in *lab.Inside) { in.Files["/etc/keepalived/keepalived.conf"] += "\n" })
		}, "serving", "by hand", "serves true Somebody has changed the file of keepalived", 1},
		"keepalived is off":            {func(s *stage, _, other int) { s.lab.Open(other, func(in *lab.Inside) { in.Alive = "" }) }, "degraded", "One of its two machines", "broken false keepalived does not run", 1},
		"both have the public address": {func(s *stage, _, other int) { s.lab.Open(other, func(in *lab.Inside) { in.Deaf = true }) }, "degraded", "Both of its machines have the public address", "serves false ", 2},
		"a newer template": {func(s *stage, _, _ int) {
			s.exec(`INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, state, made_at, created_at) SELECT 'new-' || node, connection_id, node, vmid + 50, name, true, 'ready', now() + interval '1 hour', now() FROM balancer_templates`)
		}, "serving", "", "serves false ", 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStage(t)
			b := s.make(asked(s.opens()))
			id, at := b.text("id"), s.machines(b.text("id"))
			holder := s.lab.Holders("203.0.113.10")[0]
			other := at[0] + at[1] - holder
			tt.spoil(s, holder, other)
			s.lab.Changes()
			for range 2 {
				s.job()
			}
			b = s.want(200, "ann", "GET", mine+"/"+id, nil)
			if b.text("state") != tt.state || !strings.Contains(b.text("problem"), tt.problem) || (b.text("problem") == "") != (tt.problem == "") || b.body["newer"] != (name == "a newer template") {
				t.Errorf("the tenant reads %s", b.Body)
			}
			if text := b.Body.String(); strings.Contains(text, "90") && strings.Contains(text, fmt.Sprint(other)) || strings.Contains(text, "HAProxy") {
				t.Errorf("the tenant reads about the machines: %s", text)
			}
			g := s.want(200, "root", "GET", every+"/"+id, nil).body["guests"].([]any)[slices.Index(at, other)].(object)
			if got := fmt.Sprint(g["how"], " ", g["changed"], " ", g["why"]); got != tt.how {
				t.Errorf("the provider reads %q, want %q", got, tt.how)
			}
			if got := s.lab.Holders("203.0.113.10"); len(got) != tt.holds {
				t.Errorf("%v have the address", got)
			}
			for _, call := range s.lab.Changes() {
				if !strings.Contains(call, "/agent/exec ") || !strings.Contains(call, "pxc-look") {
					t.Errorf("the job did %s", call)
				}
			}
		})
	}
}

// found are the alerts that there would be at a time, by the tenant that reads them.
func (s *stage) found(at time.Time) map[string][]alerts.Finding {
	s.Helper()
	all, err := findings(s.Context(), s.DB, at)
	if err != nil {
		s.Fatal(err)
	}
	return all
}

// The provider hears of a machine that is down, and the tenant of a balancer that does not
// serve and of a certificate that ends. A look that went wrong once is no alert.
func TestAlerts(t *testing.T) {
	s := newStage(t)
	if err := s.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	cert := s.want(201, "ann", "POST", certificates, paperOf(t, nil, "www.example.test").body("shop")).text("id")
	s.want(201, "ann", "POST", certificates, paperOf(t, nil, "old.example.test").body("nobody needs it"))
	b := s.make(asked(s.opens(), object{"listeners": []object{door(object{"port": 443, "protocol": "https", "certificates": []string{cert}})}}))
	id, at := b.text("id"), s.machines(b.text("id"))
	s.job()
	soon := func() time.Time { return now().Add(5 * time.Minute) }
	if got := s.found(soon()); len(got) != 0 {
		t.Fatalf("nothing is wrong, and there is %v", got)
	}
	texts := func(all []alerts.Finding) (out []string) {
		for _, f := range all {
			out = append(out, f.Severity+" "+f.Source+": "+f.Message)
		}
		return out
	}

	s.lab.Change(at[0], func(g *lab.Guest) { g.Status = "stopped" })
	s.job()
	if got := s.found(now()); len(got) != 0 {
		t.Errorf("at once there is %v", got)
	}
	s.equal("a machine that is off", texts(s.found(soon())["default"]), fmt.Sprintf("[warn c1: The machine %d on %s of the load balancer “web” (Acme) is off: It is stopped]", at[0], s.lab.Guest(at[0]).Node))
	if got := s.found(soon())["acme"]; len(got) != 0 {
		t.Errorf("the tenant hears of a machine: %v", got)
	}

	s.lab.Change(at[1], func(g *lab.Guest) { g.Status = "stopped" })
	s.job()
	s.equal("a balancer that is down", texts(s.found(soon())["acme"]), "[crit Shop: The load balancer “web” does not serve.]")
	if got := s.found(soon())["default"]; len(got) != 2 || got[0].Severity != "crit" {
		t.Errorf("the provider hears %v", got)
	}

	// The cluster is away. Nobody knows whether it is over, so the alerts stay.
	s.lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Away: true} }
	_ = s.pass()
	if got := s.found(soon()); len(got["acme"]) != 1 || len(got["default"]) != 2 {
		t.Errorf("without an answer of the cluster there is %v", got)
	}
	s.lab.Trouble = nil
	for _, vmid := range at {
		s.lab.Restart(vmid)
	}
	s.job()
	if got := s.found(soon()); len(got) != 0 {
		t.Errorf("it serves again, and there is %v", got)
	}
	// And one that serves is not down because nobody could look.
	s.lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Away: true} }
	_ = s.pass()
	if got := s.found(soon()); len(got) != 0 {
		t.Errorf("nobody could look, and there is %v", got)
	}
	s.lab.Trouble = nil

	s.exec(`UPDATE balancer_certificates SET ends_at = '2030-02-15 10:00'`)
	for when, want := range map[string]string{
		"2030-01-31T10:00:00Z": "[]",
		"2030-02-01T11:00:00Z": "[warn Shop: The certificate “shop” ends on 2030-02-15. The load balancer “web” uses it.]",
		"2030-02-15T10:01:00Z": "[crit Shop: The certificate “shop” ended on 2030-02-15. The load balancer “web” uses it.]",
	} {
		s.job()
		day, err := time.Parse(time.RFC3339, when)
		if err != nil {
			t.Fatal(err)
		}
		s.equal(when, texts(s.found(day)["acme"]), want)
	}

	s.exec(`UPDATE balancers SET deleting_at = now()`)
	s.lab.Change(at[0], func(g *lab.Guest) { g.Status = "stopped" })
	day, _ := time.Parse(time.RFC3339, "2030-02-01T11:00:00Z")
	if got := s.found(day); len(got["default"]) != 0 {
		t.Errorf("one that is being deleted: %v", got)
	}
	_ = id
}

// The node of a machine is off, and the cluster says so. That is not the same as a cluster
// that does not answer: people hear of it.
func TestNodeOff(t *testing.T) {
	for machines, want := range map[int]struct{ state, severity, tenant string }{
		1: {"down", "crit", "[The load balancer “web” does not serve.]"},
		2: {"degraded", "warn", "[]"},
	} {
		t.Run(fmt.Sprint(machines), func(t *testing.T) {
			s := newStage(t)
			b := s.make(asked(s.opens(), object{"machines": machines}))
			id, vmid := b.text("id"), s.lab.Holders("203.0.113.10")[0]
			node := s.lab.Guest(vmid).Node
			soon := func() (tenant, provider []string) {
				all := s.found(now().Add(5 * time.Minute))
				for _, f := range all["acme"] {
					tenant = append(tenant, f.Message)
				}
				for _, f := range all["default"] {
					provider = append(provider, f.Severity+" "+f.Message)
				}
				return tenant, provider
			}
			hears := func() {
				t.Helper()
				tenant, provider := soon()
				s.equal("the tenant hears", tenant, want.tenant)
				s.equal("the provider hears", provider, fmt.Sprintf("[%s The machine %d on %s of the load balancer “web” (Acme) is off: Its node is off]", want.severity, vmid, node))
			}
			s.lab.Power(node, false)
			s.job()
			s.job()
			if b = s.want(200, "ann", "GET", mine+"/"+id, nil); b.text("state") != want.state || strings.Contains(b.Body.String(), node) {
				t.Errorf("the tenant reads %s", b.Body)
			}
			hears()

			// Then nobody can look at all, and nothing is over.
			s.lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Away: true} }
			_ = s.pass()
			if tenant, provider := soon(); fmt.Sprint(tenant) != want.tenant || len(provider) != 1 {
				t.Errorf("with the cluster away there is %q and %q", tenant, provider)
			}
			s.lab.Trouble = nil

			s.lab.Power(node, true)
			s.job()
			if tenant, provider := soon(); len(tenant)+len(provider) != 0 {
				t.Errorf("the node is back, and there is %q and %q", tenant, provider)
			}
		})
	}
}

// The provider starts the machines that are off. Nobody else can, and no other machine is
// started.
func TestStart(t *testing.T) {
	s := newStage(t)
	b := s.make(asked(s.opens()))
	id, at := b.text("id"), s.machines(b.text("id"))
	path := every + "/" + id + "/start"
	stop := func() {
		for _, vmid := range at {
			s.lab.Change(vmid, func(g *lab.Guest) { g.Status = "stopped" })
		}
	}
	stop()
	s.role("looks", "admin.settings.view")
	s.user("lena", "default", "looks", "global", "")
	for user, status := range map[string]int{"": 401, "ann": 403, "olga": 403, "bob": 403, "lena": 403} {
		if r := s.ask(user, "POST", path, nil); r.Code != status {
			t.Errorf("%q starts it: %d %s", user, r.Code, r.Body)
		}
	}
	if s.lab.Guest(at[0]).Status != "stopped" {
		t.Error("somebody who may not has started a machine")
	}
	r := s.want(200, "root", "POST", path, nil, "User-Agent", "secret browser")
	if r.text("state") != "serving" || r.body["serving"] != 2.0 {
		t.Errorf("then it is %s", r.Body)
	}
	if r := s.want(409, "root", "POST", path, nil); r.text("code") != "NOTHING_TO_START" {
		t.Errorf("both run already: %s", r.Body)
	}
	if got := s.names(`SELECT concat_ws(' ', tenant_id, action, status, user_email, user_agent) FROM audit_logs WHERE action = 'start' AND status = 'success'`); !slices.Equal(got, []string{"acme start success root@example.test", "default start success root@example.test secret browser"}) {
		t.Errorf("the logs have %q", got)
	}

	stop()
	s.lab.Change(at[0], func(g *lab.Guest) { g.Config["smbios1"] = "uuid=somebody-else" })
	r = s.want(409, "root", "POST", path, nil)
	if r.text("code") != "NOT_STARTED" || !strings.Contains(r.text("error"), fmt.Sprint(at[0])) || s.lab.Guest(at[0]).Status != "stopped" || s.lab.Guest(at[1]).Status != "running" {
		t.Errorf("another machine has the number: %s", r.Body)
	}
	// One was started all the same, and the tenant reads that. Why the other one was not is
	// for the provider.
	if got := s.names(`SELECT concat_ws(' ', tenant_id, action, status, error_message IS NOT NULL) FROM audit_logs WHERE action = 'start' AND user_email = 'root@example.test' AND (error_message LIKE 'The machine %' OR tenant_id = 'acme')`); !slices.Equal(got, []string{"acme start success f", "acme start success f", "default start failure t"}) {
		t.Errorf("when one of two was started the logs have %q", got)
	}
	s.want(409, "root", "POST", path, nil)
	if got := s.names(`SELECT status FROM audit_logs WHERE action = 'start' AND user_email = 'root@example.test' AND tenant_id = 'acme'`); len(got) != 2 {
		t.Errorf("nothing was started, and the tenant reads %q", got)
	}
	s.exec(`UPDATE balancer_platforms SET paused = true`)
	if r := s.want(409, "root", "POST", path, nil); r.text("code") != "BALANCERS_PAUSED" {
		t.Errorf("while it rests: %s", r.Body)
	}
	s.exec(`UPDATE balancer_platforms SET paused = false`, `UPDATE balancers SET holder = 'x', beat = now() AT TIME ZONE 'UTC'`)
	if r := s.want(409, "root", "POST", path, nil); r.text("code") != "BUSY" {
		t.Errorf("while somebody works on it: %s", r.Body)
	}
	if r := s.ask("root", "POST", every+"/nothing/start", nil); r.Code != 404 {
		t.Errorf("one that is not there: %d", r.Code)
	}
}

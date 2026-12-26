package balancers

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// known returns by what the machines of a balancer are known. A new one can get the number of
// one that is gone.
func (s *stage) known(id string) []string {
	s.Helper()
	return s.names(`SELECT 'uuid=' || uuid FROM balancer_machines WHERE balancer_id = '` + id + `'`)
}

func (s *stage) uuid(vmid int) string { return fmt.Sprint(s.lab.Guest(vmid).Config["smbios1"]) }

// held watches that one machine has the public address after each change, with an open port.
// moves returns the machines that had it, in their order.
func (s *stage) held() (moves func() []string) {
	var mu sync.Mutex
	var seen []string
	s.lab.Changed = func(call string) {
		mu.Lock()
		defer mu.Unlock()
		has := s.lab.Holders("203.0.113.10")
		if len(has) != 1 {
			s.Errorf("after %s %v have the address", call, has)
			return
		}
		if got := s.comes(has[0], "net1", outside, "tcp", 80); got != "ACCEPT" || len(s.servers(has[0])) != 1 {
			s.Errorf("after %s %d has the address, port 80 there is %s, and the targets are %q", call, has[0], got, s.servers(has[0]))
		}
		if one := s.uuid(has[0]); len(seen) == 0 || seen[len(seen)-1] != one {
			seen = append(seen, one)
		}
	}
	return func() []string {
		s.lab.Changed = nil
		return seen
	}
}

// clean checks that nothing is left of machines that are gone, and that the balancer has
// all that it needs. The wall of a machine that somebody deleted by hand is for the job of
// backend/walls to forget.
func (s *stage) clean(gone []string, there []int, byHand bool) {
	s.Helper()
	for _, vmid := range s.lab.Numbers() {
		if slices.Contains(gone, s.uuid(vmid)) {
			s.Errorf("the machine %d is still there", vmid)
		}
	}
	numbers := func(all []int) (out []string) {
		for _, vmid := range slices.Sorted(slices.Values(all)) {
			out = append(out, fmt.Sprint(vmid))
		}
		return out
	}
	tables := map[string]string{"balancer_machines": `SELECT vmid::text FROM balancer_machines`, "public_ip_cards": `SELECT vmid::text FROM public_ip_cards`}
	if !byHand {
		tables["guest_walls"], tables["guest_wall_addresses"] = `SELECT vmid::text FROM guest_walls WHERE vmid >= 9000`, `SELECT DISTINCT vmid::text FROM guest_wall_addresses WHERE vmid >= 9000`
	}
	for what, sql := range tables {
		if got := s.names(sql); !slices.Equal(got, numbers(there)) {
			s.Errorf("%s has %q, and the machines are %v", what, got, there)
		}
	}
}

// New machines take the place of the old ones, one after the other. All the time one has
// the public address and serves.
func TestRenew(t *testing.T) {
	for name, tt := range map[string]struct {
		before, after int
		size          string
		made          int // new machines
	}{
		"one": {1, 1, "", 1}, "two": {2, 2, "", 2}, "one becomes two, and larger": {1, 2, "large", 2}, "two become one": {2, 1, "medium", 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStage(t)
			b := s.make(asked(s.opens(), object{"machines": tt.before}))
			id, before := b.text("id"), s.known(b.text("id"))
			s.exec(`INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, uuid, state, versions, made_at, created_at) SELECT 'new-' || node, connection_id, node, vmid, name, true, uuid, 'ready', versions, now() + interval '1 hour', now() FROM balancer_templates`)
			if b = s.want(200, "ann", "GET", mine+"/"+id, nil); b.body["newer"] != true {
				t.Errorf("a newer template is there, and it is %s", b.Body)
			}
			body := object{}
			if tt.size != "" {
				body = object{"size": tt.size, "machines": tt.after}
			}
			moves := s.held()
			var r reply
			if len(body) == 0 {
				r = s.want(202, "ann", "POST", mine+"/"+id+"/renew", nil)
			} else {
				r = s.want(202, "ann", "POST", mine+"/"+id+"/renew", body)
			}
			if work, _ := r.body["work"].(object); r.text("state") != "changing" || work["title"] != "Renew the balancer" {
				t.Errorf("the answer is %s", r.Body)
			}
			b = s.after(id)
			had := moves()
			if b.text("state") != "serving" || b.text("problem") != "" || b.body["machines"] != float64(tt.after) || b.body["serving"] != float64(tt.after) || b.body["newer"] != false || b.body["work"].(object)["status"] != "done" {
				t.Fatalf("it is %s\n%s", b.Body, s.log(id))
			}
			at := s.machines(id)
			if after := s.known(id); len(at) != tt.after || slices.ContainsFunc(after, func(one string) bool { return slices.Contains(before, one) }) {
				t.Errorf("the machines were %q and are %q", before, after)
			}
			// The address moves once, and never back.
			if len(had) != 2 || !slices.Contains(before, had[0]) || slices.Contains(before, had[1]) {
				t.Errorf("the machines were %q, and the address was at %q", before, had)
			}
			s.clean(before, at, false)
			s.equal("the private addresses", b.body["privateAddresses"], "[10.0.0.2 10.0.0.3]")
			size, _ := sizeOf(b.text("size"))
			if tt.size != "" && size.Name != tt.size {
				t.Errorf("its size is %s", size.Name)
			}
			made := 0
			for _, call := range s.lab.Changes() {
				if strings.Contains(call, "/clone ") && strings.HasPrefix(call, "POST ") {
					made++
				}
			}
			if made != tt.made+tt.before {
				t.Errorf("%d machines were made", made)
			}
			for _, vmid := range at {
				g := s.lab.Guest(vmid)
				if g.Config["cores"] != fmt.Sprint(size.Cores) || g.Config["memory"] != fmt.Sprint(size.Memory) || !strings.Contains(s.loaded(vmid), fmt.Sprintf("    maxconn %d\n", size.Connections)) {
					t.Errorf("the size of %d is %v\n%s", vmid, g.Config, s.loaded(vmid))
				}
			}
			if got := s.names(`SELECT action || ' ' || status || ' ' || coalesce(details->>'size', '') FROM audit_logs WHERE resource_type = 'balancer' AND action LIKE 'renew%' AND tenant_id = 'acme'`); !slices.Equal(got, []string{"renew success " + size.Name, "renew.end success "}) {
				t.Errorf("the log has %q", got)
			}
			// The job has nothing to do.
			s.lab.Changes()
			s.job()
			if got := s.applied(); len(got) != 0 {
				t.Errorf("the job sent something to %q", got)
			}
		})
	}
}

func TestRenewRefuses(t *testing.T) {
	s := newStage(t)
	b := s.make(asked(s.opens(), object{"machines": 1}))
	at := mine + "/" + b.text("id") + "/renew"
	for user, status := range map[string]int{"": 401, "olga": 403, "vic": 403, "bob": 404} {
		if r := s.ask(user, "POST", at, nil); r.Code != status {
			t.Errorf("%q renews it: %d %s", user, r.Code, r.Body)
		}
	}
	for field, body := range map[string]object{"size": {"size": "huge"}, "machines": {"machines": 3}, "": {"node": "pve1"}} {
		if r := s.want(400, "ann", "POST", at, body); fmt.Sprint(r.body["field"]) != field {
			t.Errorf("%v: %s", body, r.Body)
		}
	}
	refused := func(what string, status int, code string) {
		t.Helper()
		if r := s.want(status, "ann", "POST", at, nil); r.text("code") != code {
			t.Errorf("%s: %s", what, r.Body)
		}
	}
	s.exec(`UPDATE balancer_platforms SET paused = true`)
	refused("while it rests", 409, "BALANCERS_PAUSED")
	// What is there can be renewed also where nobody makes new ones any more.
	s.exec(`UPDATE balancer_platforms SET paused = false, offered = false`, `UPDATE balancer_templates SET state = 'making'`)
	refused("without a template", 409, "NOT_READY")
	s.exec(`UPDATE balancer_templates SET state = 'ready'`)
	s.lab.Firewall(false)
	refused("with the firewall off", 409, "CLUSTER_FIREWALL_OFF")
	s.lab.Firewall(true)
	s.exec(`UPDATE balancers SET served_at = NULL`)
	refused("one that never served", 409, "NOT_MADE")
	s.exec(`UPDATE balancers SET served_at = now(), deleting_at = now()`)
	refused("one that is being deleted", 409, "DELETING")
	s.exec(`UPDATE balancers SET deleting_at = NULL`)
	if n := s.names(`SELECT kind FROM k8s_runs WHERE kind = '` + renewRun + `'`); len(n) != 0 {
		t.Errorf("a refusal began %q", n)
	}
	s.want(202, "ann", "POST", at, nil)
	refused("twice", 409, "BUSY")
	if b = s.after(b.text("id")); b.text("state") != "serving" {
		t.Errorf("it is %s", b.Body)
	}
}

// Whatever answer is lost, nothing is there twice, and in the end only new machines.
func TestRenewLostAnswer(t *testing.T) {
	stage := func(t *testing.T) (*stage, string) {
		s := newStage(t)
		return s, s.make(asked(s.opens(), object{"machines": 1})).text("id")
	}
	s, id := stage(t)
	s.lab.Changes()
	s.want(202, "ann", "POST", mine+"/"+id+"/renew", nil)
	if b := s.after(id); b.text("state") != "serving" {
		t.Fatalf("it is %s\n%s", b.Body, s.log(id))
	}
	all := len(s.lab.Changes())
	if all < 30 {
		t.Fatalf("it was renewed with %d calls", all)
	}
	for n := range all {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			t.Parallel()
			s, id := stage(t)
			var mu sync.Mutex
			times, lost := 0, ""
			moves, before := s.held(), s.known(id)
			s.lab.Trouble = func(method, path string, form url.Values) *lab.Trouble {
				mu.Lock()
				defer mu.Unlock()
				if method == "GET" {
					return nil
				}
				if times++; times != n+1 {
					return nil
				}
				lost = method + " " + path + " " + form.Encode()
				return &lab.Trouble{Lost: true}
			}
			s.want(202, "ann", "POST", mine+"/"+id+"/renew", nil)
			b := s.after(id)
			for tries := 0; b.body["work"] != nil && b.body["work"].(object)["canContinue"] == true && tries < 2; tries++ {
				s.want(202, "ann", "POST", mine+"/"+id+"/continue", nil)
				b = s.after(id)
			}
			moves()
			if b.text("state") != "serving" || b.text("problem") != "" || lost == "" {
				t.Fatalf("after %.200q was lost it is %s\n%s", lost, b.Body, s.log(id))
			}
			s.equal("the machines", s.lab.Numbers(), "[105 106 107 205 9000 9001 9003]")
			s.clean(before, []int{9003}, false)
		})
	}
}

// The new machine does not take the address. Then the old one has it again, and stays.
func TestRenewGoesBack(t *testing.T) {
	s := newStage(t)
	serveWithin = 50 * time.Millisecond
	t.Cleanup(func() { serveWithin = time.Minute })
	b := s.make(asked(s.opens(), object{"machines": 1}))
	id, old, before := b.text("id"), s.machines(b.text("id"))[0], s.known(b.text("id"))
	var told []string // what the old machine was told about the address
	s.lab.Changed = func(call string) {
		for _, script := range []string{"pxc-rest", "pxc-rise"} {
			if strings.Contains(call, "/qemu/"+fmt.Sprint(old)+"/") && strings.Contains(call, "command="+script) {
				told = append(told, script)
			}
		}
		if strings.Contains(call, "command=pxc-rest") {
			s.lab.Open(9003, func(in *lab.Inside) { in.Loaded = "" })
		}
	}
	s.want(202, "ann", "POST", mine+"/"+id+"/renew", nil)
	b = s.after(id)
	s.lab.Changed = nil
	if got := s.lab.Holders("203.0.113.10"); !slices.Equal(got, []int{old}) || s.lab.Guest(old) == nil {
		t.Errorf("%v have the address\n%s", got, s.log(id))
	}
	if !slices.Equal(told, []string{"pxc-rest", "pxc-rise"}) || !strings.Contains(s.log(id), "No machine took the public address") {
		t.Errorf("the old machine was told %q\n%s", told, s.log(id))
	}
	if work, _ := b.body["work"].(object); b.text("state") != "serving" || work["status"] != "failed" || work["canContinue"] != true || !strings.Contains(b.text("problem"), "replaced") {
		t.Errorf("it is %s", b.Body)
	}
	// It can still be changed, on both machines.
	s.lab.Open(9003, func(in *lab.Inside) { in.Loaded = in.Files["/etc/haproxy/haproxy.cfg"] })
	s.change(202, b, object{"listeners": []object{door(object{"port": 8080})}})
	if b = s.after(id); b.text("state") != "serving" || !strings.Contains(s.loaded(old), ":8080\n") || !strings.Contains(s.loaded(9003), ":8080\n") || !strings.Contains(b.text("problem"), "replaced") {
		t.Errorf("after a change it is %s\n%s", b.Body, s.log(id))
	}
	s.want(202, "ann", "POST", mine+"/"+id+"/renew", nil)
	if b = s.after(id); b.text("state") != "serving" || b.text("problem") != "" || len(s.machines(id)) != 1 {
		t.Errorf("renewed once more it is %s\n%s", b.Body, s.log(id))
	}
	s.clean(before, s.machines(id), false)
}

// The new machine fails once it is there and before the old one goes. The last one that
// serves stays.
func TestLastOneStays(t *testing.T) {
	s := newStage(t)
	b := s.make(asked(s.opens(), object{"machines": 1}))
	id, old := b.text("id"), s.machines(b.text("id"))[0]
	s.lab.Changed = func(call string) {
		if strings.Contains(call, "/qemu/9003/") && strings.Contains(call, "command=pxc-look") {
			s.lab.Open(9003, func(in *lab.Inside) { in.Loaded = "" })
		}
	}
	s.want(202, "ann", "POST", mine+"/"+id+"/renew", nil)
	b = s.after(id)
	if got := s.lab.Holders("203.0.113.10"); !slices.Equal(got, []int{old}) || s.lab.Guest(old) == nil {
		t.Errorf("%v have the address", got)
	}
	if work, _ := b.body["work"].(object); work["status"] != "failed" || work["canContinue"] != true || !strings.Contains(s.log(id), fmt.Sprintf("so the machine %d stays", old)) {
		t.Errorf("it is %s\n%s", b.Body, s.log(id))
	}
	s.lab.Changed = nil

	// A node that the cluster does not hear may still run its machines.
	s.lab.Power(s.lab.Guest(old).Node, false)
	stored, err := anyBalancer(t.Context(), s.DB, id)
	if err != nil {
		t.Fatal(err)
	}
	w, err := openWork(t.Context(), s.Kit, stored)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(w.machines, func(m machine) bool { return m.VMID == old })
	if _, err := w.handOver(t.Context(), &w.machines[at]); err == nil || !strings.Contains(err.Error(), "stays") {
		t.Errorf("with its node off: %v", err)
	}
}

// The node of a single balancer is off. A machine on another node takes over, and the old
// one goes once its node is back. It never takes the address again.
func TestOldNodeComesBack(t *testing.T) {
	s := newStage(t)
	b := s.make(asked(s.opens(), object{"machines": 1}))
	id, old, before := b.text("id"), s.machines(b.text("id"))[0], s.known(b.text("id"))
	node := s.lab.Guest(old).Node
	s.lab.Power(node, false)
	s.job()
	if b = s.want(200, "ann", "GET", mine+"/"+id, nil); b.text("state") != "down" {
		t.Errorf("without its node it is %s", b.Body)
	}
	s.want(202, "ann", "POST", mine+"/"+id+"/renew", nil)
	b = s.after(id)
	at := s.machines(id)
	if work, _ := b.body["work"].(object); b.text("state") != "serving" || work["status"] != "failed" || work["canContinue"] != true || b.text("problem") == "" || strings.Contains(b.Body.String(), node) {
		t.Fatalf("it is %s\n%s", b.Body, s.log(id))
	}
	if len(at) != 2 || !slices.Contains(at, old) {
		t.Fatalf("the machines are %v, and nobody knows whether %d is gone", at, old)
	}
	new := at[0] + at[1] - old
	if got := s.lab.Holders("203.0.113.10"); !slices.Equal(got, []int{new}) || s.lab.Guest(new).Node == node {
		t.Errorf("%v have the address", got)
	}
	s.job()
	if b = s.want(200, "ann", "GET", mine+"/"+id, nil); b.text("state") != "serving" {
		t.Errorf("the job says %s", b.Body)
	}

	s.lab.Power(node, true)
	s.lab.Restart(old)
	if got := s.lab.Holders("203.0.113.10"); !slices.Equal(got, []int{new}) {
		t.Errorf("the node is back, and %v have the address", got)
	}
	s.want(202, "ann", "POST", mine+"/"+id+"/continue", nil)
	if b = s.after(id); b.text("state") != "serving" || b.text("problem") != "" {
		t.Errorf("then it is %s\n%s", b.Body, s.log(id))
	}
	s.clean(before, []int{new}, false)
}

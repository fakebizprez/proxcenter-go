package balancers

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// change sends a balancer back as the server showed it, with some of it changed.
func (s *stage) change(status int, b reply, changes ...object) reply {
	s.Helper()
	body := object{"version": b.body["version"], "name": b.body["name"], "note": b.body["note"], "listeners": b.body["listeners"]}
	for _, c := range changes {
		maps.Copy(body, c)
	}
	return s.want(status, "ann", "PUT", mine+"/"+b.text("id"), body)
}

// after waits for the end of the work on a balancer, and shows it.
func (s *stage) after(id string) reply {
	s.Helper()
	k8sruns.Of(s.Kit).Wait()
	return s.want(200, "ann", "GET", mine+"/"+id, nil)
}

// applied returns the machines that were given a file for HAProxy, in their order.
func (s *stage) applied() (out []string) {
	for _, call := range s.lab.Changes() {
		if strings.Contains(call, "/agent/exec ") && strings.Contains(call, "pxc-apply") {
			out = append(out, strings.Split(call, "/")[4])
		}
	}
	return out
}

func (s *stage) loaded(vmid int) (file string) {
	s.lab.Open(vmid, func(in *lab.Inside) { file = in.Loaded })
	return file
}

// open checks that the firewall of a machine lets in every port that HAProxy listens on.
func (s *stage) open(vmid int, call string) {
	for line := range strings.Lines(s.loaded(vmid)) {
		if at, is := strings.CutPrefix(line, "    bind 203.0.113.10:"); is {
			port := 0
			_, _ = fmt.Sscan(at, &port)
			if got := s.comes(vmid, "net1", outside, "tcp", port); got != "ACCEPT" {
				s.Errorf("after %s HAProxy of %d listens on %d, and the firewall says %s", call, vmid, port, got)
			}
		}
	}
}

// job lets the job of a server look once at all balancers.
func (s *stage) job() {
	s.Helper()
	if err := s.pass(); err != nil {
		s.Error(err)
	}
}

func (s *stage) pass() error {
	j := newJob(s.Kit)
	defer j.lease.Release()
	return j.pass(s.Context())
}

func TestChange(t *testing.T) {
	s := newStage(t)
	pool := s.opens()
	b := s.make(asked(pool, object{"listeners": []object{door(), door(object{"port": 25, "protocol": "tcp"})}}))
	id, at := b.text("id"), s.machines(b.text("id"))
	before := map[int]string{}
	for _, vmid := range at {
		before[vmid] = fmt.Sprint(s.lab.Guest(vmid).Config)
	}
	holder := s.lab.Holders("203.0.113.10")[0]
	s.lab.Changes()

	// A name alone is no work for the machines.
	if r := s.change(202, b, object{"name": "shop", "note": "two\nlines"}); r.text("name") != "shop" || r.body["version"] != 2.0 || r.text("state") != "serving" {
		t.Errorf("a new name: %s", r.Body)
	}
	if did := s.lab.Changes(); len(did) != 0 {
		t.Errorf("a new name changed %q", did)
	}
	if got := s.names(`SELECT hostname FROM vdc_ipam_allocations WHERE hostname IS NOT NULL`); !slices.Equal(got, []string{"Load balancer shop", "Load balancer shop"}) {
		t.Errorf("the addresses are called %q", got)
	}
	if r := s.change(409, b, object{"name": "old"}); r.text("code") != "CHANGED" {
		t.Errorf("a change of an old version: %s", r.Body)
	}

	// Port 80 stays with one target more, 25 goes and 443 comes.
	b = s.want(200, "ann", "GET", mine+"/"+id, nil)
	first := b.body["listeners"].([]any)[0].(object)
	first["targets"] = append(first["targets"].([]any), object{"address": "10.0.0.12", "port": 8080, "weight": 5})
	s.lab.Changed = func(call string) {
		for _, vmid := range at {
			s.open(vmid, call)
		}
	}
	r := s.change(202, b, object{"listeners": []any{first, door(object{"port": 443, "protocol": "passthrough"})}})
	if work, _ := r.body["work"].(object); r.text("state") != "changing" || work["title"] != "Change the balancer" || r.body["version"] != 3.0 {
		t.Errorf("the answer is %s", r.Body)
	}
	b = s.after(id)
	s.lab.Changed = nil
	if b.text("state") != "serving" || b.body["serving"] != 2.0 || b.text("problem") != "" {
		t.Fatalf("it is %s\n%s", b.Body, s.log(id))
	}
	if got := s.applied(); len(got) != 2 || got[0] == fmt.Sprint(holder) || got[1] != fmt.Sprint(holder) {
		t.Errorf("%d has the address, and the change went to %q", holder, got)
	}
	if now := s.lab.Holders("203.0.113.10"); !slices.Equal(now, []int{holder}) {
		t.Errorf("the address moved from %d to %v", holder, now)
	}
	for _, vmid := range at {
		file := s.loaded(vmid)
		if !strings.Contains(file, "bind 203.0.113.10:443\n") || strings.Contains(file, ":25\n") || !strings.Contains(file, "server t1 10.0.0.11:8080 ") || !strings.Contains(file, "server t2 10.0.0.12:8080 id 2 weight 5 ") {
			t.Errorf("%d has\n%s", vmid, file)
		}
		for port, want := range map[int]string{80: "ACCEPT", 443: "ACCEPT", 25: "DROP"} {
			if got := s.comes(vmid, "net1", outside, "tcp", port); got != want {
				t.Errorf("port %d of %d: %s", port, vmid, got)
			}
		}
		if now := fmt.Sprint(s.lab.Guest(vmid).Config); now != before[vmid] {
			t.Errorf("the machine %d was changed from %s to %s", vmid, before[vmid], now)
		}
	}
	if got := s.names(`SELECT action || ' ' || status FROM audit_logs WHERE resource_type = 'balancer' AND action LIKE 'update%' AND status = 'success'`); !slices.Equal(got, []string{"update success", "update success", "update.end success"}) {
		t.Errorf("the log has %q", got)
	}

	// Other targets alone are no work for the firewall, and no row about the address.
	attached := func() int {
		return len(s.names(`SELECT id FROM audit_logs WHERE resource_type = 'public_ip' AND action = 'attach'`))
	}
	if n := attached(); n != 6 { // the card of each machine, and its ports opened and closed
		t.Errorf("the log has %d rows about the address", n)
	}
	s.lab.Changes()
	n := attached()
	all := b.body["listeners"].([]any)
	all[0].(object)["targets"].([]any)[1].(object)["weight"] = 7
	s.change(202, b)
	if b = s.after(id); b.text("state") != "serving" || !strings.Contains(s.loaded(holder), " weight 7 ") || attached() != n {
		t.Errorf("it is %s, with %d rows about the address and before %d", b.Body, attached(), n)
	}
	for _, call := range s.lab.Changes() {
		if !strings.Contains(call, "/agent/") {
			t.Errorf("other targets changed %s", call)
		}
	}

	// What the server showed can be sent back, and is no change.
	s.lab.Changes()
	if r := s.change(202, b); r.text("state") != "serving" || len(s.lab.Changes()) != 0 {
		t.Errorf("the same once more: %s", r.Body)
	}
	// What is left out stays as it is. No listener goes because somebody forgot them.
	b = s.want(200, "ann", "GET", mine+"/"+id, nil)
	was := fmt.Sprint(b.body["listeners"])
	r = s.want(202, "ann", "PUT", mine+"/"+id, object{"version": b.body["version"], "note": "x"})
	if r.text("name") != b.text("name") || r.text("note") != "x" || fmt.Sprint(r.body["listeners"]) != was || len(s.lab.Changes()) != 0 {
		t.Errorf("a new note alone: %s", r.Body)
	}
	if r := s.want(409, "ann", "PUT", mine+"/"+id, object{"name": "x"}); r.text("code") != "CHANGED" {
		t.Errorf("without a version: %s", r.Body)
	}
	b = s.want(200, "ann", "GET", mine+"/"+id, nil)
	for name, tt := range map[string]struct {
		field  string
		change object
	}{
		"no name":                 {"name", object{"name": ""}},
		"a target elsewhere":      {"listeners[1].targets[1]", object{"listeners": []object{door(object{"port": 81}), door(object{"targets": []object{{"vmid": 105, "port": 80}, {"vmid": 205, "port": 80}}})}}},
		"another machine":         {"", object{"machines": 1}},
		"a listener of nobody":    {"listeners[0].id", object{"listeners": []object{door(object{"id": secondExample})}}},
		"a certificate of nobody": {"certificates", object{"listeners": []object{door(object{"protocol": "https", "certificates": []string{"x"}})}}},
	} {
		if r := s.change(400, b, tt.change); fmt.Sprint(r.body["field"]) != tt.field {
			t.Errorf("%s: %s", name, r.Body)
		}
	}
	other := s.make(asked(pool, object{"name": "other", "machines": 1}))
	if r := s.change(409, other, object{"name": "shop"}); r.text("code") != "NAME_TAKEN" {
		t.Errorf("the name of another one: %s", r.Body)
	}
	s.exec(`UPDATE balancer_platforms SET paused = true`)
	if r := s.change(409, b, object{"name": "x"}); r.text("code") != "BALANCERS_PAUSED" {
		t.Errorf("while it rests: %s", r.Body)
	}
	s.exec(`UPDATE balancer_platforms SET paused = false`)

	// The cluster is away. A tenant reads nothing about where it is.
	s.lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Away: true} }
	if r := s.change(503, b, object{"listeners": []object{}}); r.text("code") != "CLUSTER_AWAY" || strings.Contains(r.Body.String(), "127.0.0.1") {
		t.Errorf("without the cluster: %s", r.Body)
	}
	s.lab.Trouble = nil
}

// Two changes at the same time: one of them is told to wait.
func TestChangeTogether(t *testing.T) {
	s := newStage(t)
	b := s.make(asked(s.opens(), object{"machines": 1}))
	goAhead := make(chan struct{})
	var once sync.Once
	s.lab.Trouble = func(method, path string, form url.Values) *lab.Trouble {
		if strings.HasSuffix(path, "/agent/exec") && strings.Contains(fmt.Sprint(form["command"]), "pxc-apply") {
			once.Do(func() { <-goAhead })
		}
		return nil
	}
	s.change(202, b, object{"listeners": []object{}})
	now := s.want(200, "ann", "GET", mine+"/"+b.text("id"), nil)
	if r := s.change(409, now, object{"listeners": []object{door()}}); r.text("code") != "BUSY" {
		t.Errorf("a change during another one: %s", r.Body)
	}
	if r := s.change(202, now, object{"name": "a new name"}); r.text("state") != "changing" {
		t.Errorf("a new name during a change: %s", r.Body)
	}
	close(goAhead)
	if b := s.after(b.text("id")); b.text("state") != "serving" || strings.Contains(s.loaded(9002), "    bind ") {
		t.Errorf("it is %s\n%s", b.Body, s.loaded(9002))
	}
}

// HAProxy does not take a file, or systemd calls a reload done that HAProxy gave up. Then
// the old one runs on, the other machine is not touched, and nobody tries again by himself.
func TestRefusedConfig(t *testing.T) {
	for name, spoil := range map[string]func(*lab.Inside){
		"refused": func(in *lab.Inside) { in.Refuses = "[ALERT] cannot do this on pve1" },
		"kept":    func(in *lab.Inside) { in.Keeps = true },
	} {
		t.Run(name, func(t *testing.T) {
			s := newStage(t)
			b := s.make(asked(s.opens()))
			id, at := b.text("id"), s.machines(b.text("id"))
			holder := s.lab.Holders("203.0.113.10")[0]
			first := at[0] + at[1] - holder
			before := s.loaded(first)
			s.lab.Open(first, spoil)
			s.lab.Changes()
			s.change(202, b, object{"listeners": []object{door(object{"port": 8080})}})
			b = s.after(id)
			work, _ := b.body["work"].(object)
			if b.text("state") != "waiting" || work["status"] != "failed" || work["canContinue"] != true || b.body["version"] != 2.0 || !strings.Contains(b.text("problem"), "did not take") || strings.Contains(b.Body.String(), "pve1") {
				t.Errorf("it is %s", b.Body)
			}
			if got := s.applied(); !slices.Equal(got, []string{fmt.Sprint(first)}) {
				t.Errorf("the change went to %q", got)
			}
			if s.loaded(first) != before || s.loaded(holder) != before {
				t.Error("not both machines run the file from before")
			}
			// What was open before is open still, and the listener that is not there yet hurts
			// nobody.
			for _, vmid := range at {
				if got := s.comes(vmid, "net1", outside, "tcp", 80); got != "ACCEPT" {
					t.Errorf("port 80 of %d: %s", vmid, got)
				}
			}
			s.job()
			if got := s.applied(); len(got) != 0 {
				t.Errorf("the job sent it to %q again", got)
			}
			if name == "refused" && !strings.Contains(s.log(id), "cannot do this") {
				t.Errorf("the provider reads %s", s.log(id))
			}
			s.lab.Open(first, func(in *lab.Inside) { in.Refuses, in.Keeps = "", false })
			s.want(202, "ann", "POST", mine+"/"+id+"/continue", nil)
			if b = s.after(id); b.text("state") != "serving" || !strings.Contains(s.loaded(holder), ":8080\n") || s.comes(holder, "net1", outside, "tcp", 80) != "DROP" {
				t.Errorf("then it is %s\n%s", b.Body, s.log(id))
			}
		})
	}
}

// A machine that does not answer keeps what it has, and gets the change once it answers.
// The other one does not wait for it.
func TestWaits(t *testing.T) {
	silence := map[string][2]func(*stage, int){
		"a silent agent":     {func(s *stage, vmid int) { s.lab.Change(vmid, func(g *lab.Guest) { g.Silent = true }) }, func(s *stage, vmid int) { s.lab.Change(vmid, func(g *lab.Guest) { g.Silent = false }) }},
		"a node that is off": {func(s *stage, vmid int) { s.lab.Power(s.lab.Guest(vmid).Node, false) }, func(s *stage, vmid int) { s.lab.Power(s.lab.Guest(vmid).Node, true) }},
	}
	for name, turn := range silence {
		for machines, states := range map[int][2]string{1: {"unknown", "failed"}, 2: {"degraded", "failed"}} {
			if name == "a node that is off" && machines == 1 {
				states[0] = "down" // nothing serves, not even what was there before
			}
			t.Run(fmt.Sprint(name, " of ", machines), func(t *testing.T) {
				s := newStage(t)
				b := s.make(asked(s.opens(), object{"machines": machines}))
				id, at := b.text("id"), s.machines(b.text("id"))
				away := at[0]
				if machines == 2 {
					away = at[0] + at[1] - s.lab.Holders("203.0.113.10")[0]
				}
				before := s.loaded(away)
				turn[0](s, away)
				l := b.body["listeners"].([]any)[0].(object) // with the target it has
				l["port"] = 8080
				s.change(202, b)
				b = s.after(id)
				if work, _ := b.body["work"].(object); b.text("state") != states[0] || work["status"] != states[1] || b.text("problem") == "" {
					t.Fatalf("it is %s\n%s", b.Body, s.log(id))
				}
				if says := strings.Contains(b.text("problem"), "nobody can see"); says != (states[0] == "unknown") || strings.Contains(b.text("problem"), "The one before it serves") {
					t.Errorf("it says %q", b.text("problem"))
				}
				for _, vmid := range at {
					if has := strings.Contains(s.loaded(vmid), ":8080\n"); has == (vmid == away) {
						t.Errorf("%d has the change: %t", vmid, has)
					}
				}
				if s.loaded(away) != before {
					t.Error("the machine that does not answer has something else")
				}
				s.job()
				if b = s.want(200, "ann", "GET", mine+"/"+id, nil); b.text("state") != states[0] {
					t.Errorf("after a look it is %s", b.Body)
				}

				turn[1](s, away)
				s.lab.Changes()
				s.job()
				if b = s.want(200, "ann", "GET", mine+"/"+id, nil); b.text("state") != "serving" || b.body["work"] != nil || b.text("problem") != "" {
					t.Errorf("then it is %s", b.Body)
				}
				if got := s.applied(); !slices.Equal(got, []string{fmt.Sprint(away)}) {
					t.Errorf("the job sent it to %q", got)
				}
				for _, vmid := range at {
					if !strings.Contains(s.loaded(vmid), ":8080\n") || s.comes(vmid, "net1", outside, "tcp", 80) != "DROP" || s.comes(vmid, "net1", outside, "tcp", 8080) != "ACCEPT" {
						t.Errorf("%d has\n%s", vmid, s.loaded(vmid))
					}
				}
				// There is nothing more to do.
				s.job()
				for _, call := range s.lab.Changes() {
					if !strings.Contains(call, "/agent/exec ") || !strings.Contains(call, "pxc-look") {
						t.Errorf("the job goes on with %s", call)
					}
				}
			})
		}
	}
}

// The server stops while a change goes on. The next one waits, and the job finishes it.
func TestChangeAfterCrash(t *testing.T) {
	s := newStage(t)
	b := s.make(asked(s.opens(), object{"machines": 1}))
	id := b.text("id")
	s.change(202, b, object{"listeners": []object{door(object{"port": 8080})}})
	k8sruns.Of(s.Kit).Wait()
	// As if it had stopped before the first step, with the row still held.
	s.exec(`UPDATE k8s_runs SET status = 'running', seen_at = now() - interval '1 hour', instance = 'gone', lock = works_on WHERE id = (SELECT run_id FROM balancers)`,
		`UPDATE balancers SET wanted = '', state = 'waiting', holder = 'gone', beat = now() AT TIME ZONE 'UTC'`, `UPDATE balancer_machines SET has = 'x'`)
	s.lab.Changes()
	s.job()
	if got := s.applied(); len(got) != 0 {
		t.Errorf("the job works beside a run: %q", got)
	}
	// Between two steps of a run nobody holds the row.
	s.exec(`UPDATE balancers SET holder = '', beat = NULL`)
	s.job()
	if got := s.applied(); len(got) != 0 {
		t.Errorf("the job works between the steps of a run: %q", got)
	}
	s.exec(`UPDATE balancers SET holder = 'gone', beat = now() AT TIME ZONE 'UTC'`)
	s.sweep()
	s.job()
	if got := s.applied(); len(got) != 0 {
		t.Errorf("the job works beside somebody who holds the balancer: %q", got)
	}
	if b := s.want(200, "ann", "GET", mine+"/"+id, nil); b.text("state") != "waiting" || b.body["work"].(object)["status"] != "interrupted" {
		t.Errorf("it is %s", b.Body)
	}
	s.exec(`UPDATE balancers SET beat = beat - interval '3 minutes'`)
	s.job()
	if got := s.applied(); len(got) != 1 {
		t.Errorf("the job sent it to %q", got)
	}
	if b := s.want(200, "ann", "GET", mine+"/"+id, nil); b.text("state") != "serving" {
		t.Errorf("it is %s", b.Body)
	}
}

// Somebody asks how the targets are now. The machines are asked every ten seconds at most.
func TestHealth(t *testing.T) {
	s := newStage(t)
	b := s.make(asked(s.opens(), object{"listeners": []object{door(object{"targets": []object{{"vmid": 105, "port": 8080}, {"address": "10.0.0.12", "port": 80}, {"address": "10.0.0.13", "port": 80}}})}}))
	at := mine + "/" + b.text("id") + "/health"
	for _, vmid := range s.machines(b.text("id")) {
		s.lab.Open(vmid, func(in *lab.Inside) {
			in.Checks = map[string]string{"10.0.0.12:80": "L7STS 503", "10.0.0.13:80": "L4CON"}
		})
	}
	states := func(r reply) string {
		var out struct {
			Data struct {
				State     string
				Serving   int
				Listeners []struct {
					ID      string
					Port    int
					Targets []struct{ ID, State, Why string }
				}
			}
		}
		if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(out.Data.State, out.Data.Serving, out.Data.Listeners[0].Port, out.Data.Listeners[0].Targets)
	}
	s.lab.Changes()
	if got := states(s.want(200, "vic", "GET", at, nil)); got != "serving2 80 [{1 up } {2 up } {3 up }]" || len(s.lab.Changes()) != 0 {
		t.Errorf("just after it was made: %s", got)
	}
	s.exec(`UPDATE balancers SET checked_at = checked_at - interval '11 seconds', asked_at = asked_at - interval '11 seconds'`)
	const now = "serving2 80 [{1 up } {2 down answers 503} {3 down refuses the connection}]"
	if got := states(s.want(200, "vic", "GET", at, nil)); got != now {
		t.Errorf("later: %s", got)
	}
	if s.lab.Changes(); states(s.want(200, "vic", "GET", at, nil)) != now || len(s.lab.Changes()) != 0 {
		t.Error("the machines were asked twice")
	}
	s.exec(`UPDATE balancers SET checked_at = checked_at - interval '11 seconds', asked_at = asked_at - interval '11 seconds'`)
	s.lab.Changes()
	var all sync.WaitGroup
	for range 40 {
		all.Go(func() {
			if r := s.ask("vic", "GET", at, nil); r.Code != 200 {
				t.Errorf("together with others: %d %s", r.Code, r.Body)
			}
		})
	}
	all.Wait()
	if got := s.lab.Changes(); len(got) != 2 {
		t.Errorf("40 people who asked at once made %d calls", len(got))
	}
	s.exec(`UPDATE balancers SET checked_at = checked_at - interval '11 seconds', asked_at = asked_at - interval '11 seconds'`)
	for _, vmid := range s.machines(b.text("id")) {
		s.lab.Change(vmid, func(g *lab.Guest) { g.Status = "stopped" })
	}
	if got := states(s.want(200, "vic", "GET", at, nil)); got != "down0 80 [{1 unknown } {2 unknown } {3 unknown }]" {
		t.Errorf("when both machines are off: %s", got)
	}
	if r := s.want(200, "ann", "GET", mine+"/"+b.text("id"), nil); r.text("state") != "down" || r.text("problem") == "" || time.Since(s.checked()) > time.Minute {
		t.Errorf("the balancer is %s", r.Body)
	}
	if r := s.ask("bob", "GET", at, nil); r.Code != 404 {
		t.Errorf("another tenant: %d", r.Code)
	}
}

func (s *stage) checked() (at time.Time) {
	s.Helper()
	if err := s.DB.QueryRow(s.Context(), `SELECT checked_at FROM balancers`).Scan(&at); err != nil {
		s.Fatal(err)
	}
	return at
}

// A machine is only looked at, and only changed, when it is the one that was made. Another
// one with its number gets no command.
func TestForeignMachine(t *testing.T) {
	s := newStage(t)
	b := s.make(asked(s.opens(), object{"machines": 1}))
	id, vmid := b.text("id"), s.machines(b.text("id"))[0]
	s.lab.Change(vmid, func(g *lab.Guest) { g.Config["smbios1"] = "uuid=somebody-else" })
	s.lab.Changes()
	s.change(202, b, object{"listeners": []object{door(object{"port": 8080})}})
	b = s.after(id)
	s.job()
	if did := s.lab.Changes(); len(did) != 0 {
		t.Errorf("another machine was told %q", did)
	}
	if b.text("state") == "serving" {
		t.Errorf("it is %s", b.Body)
	}
}

// A target that nobody can choose any more does not keep people from changing the rest. It
// stays as it was stored, and the machines do not get it.
func TestDeadTargetStays(t *testing.T) {
	s := newStage(t)
	dead := []object{{"vmid": 105, "port": 80}, {"address": "10.0.0.12", "port": 80}}
	b := s.make(asked(s.opens(), object{"machines": 1, "listeners": []object{door(object{"targets": dead}), door(object{"port": 81, "targets": dead}), door(object{"port": 25, "protocol": "tcp", "targets": nil})}}))
	id := b.text("id")
	s.machine(108, "vdc-acme-shop", "front", "BC:24:11:00:01:08")
	s.gives("front", "v1", "10.0.0.18", "BC:24:11:00:01:08", 108)
	s.lab.Drop(105)
	s.gives("front", "v1", "10.0.0.12", "BC:24:11:00:09:12", 0) // to a guest that is just being made
	listeners := func() []any { return s.want(200, "ann", "GET", mine+"/"+id, nil).body["listeners"].([]any) }

	// Another port, weight, guest or address is another target, and that is checked.
	for field, change := range map[string]func(targets []any){
		"listeners[0].targets[0]": func(all []any) { all[0].(object)["port"] = 8080 },
		"listeners[0].targets[1]": func(all []any) { all[1].(object)["weight"] = 9 },
	} {
		all := listeners()
		change(all[0].(object)["targets"].([]any))
		if r := s.change(400, b, object{"listeners": all}); r.text("field") != field {
			t.Errorf("a dead target that was changed: %s, want %s", r.Body, field)
		}
	}
	// What the answer says of its address counts for nothing.
	all := listeners()
	all[0].(object)["targets"].([]any)[0].(object)["address"] = "10.0.0.99"
	s.change(202, b, object{"listeners": all[:2]})
	b = s.after(id)
	if b.text("state") != "serving" || len(b.body["listeners"].([]any)) != 2 {
		t.Fatalf("it is %s\n%s", b.Body, s.log(id))
	}
	first := b.body["listeners"].([]any)[0].(object)["targets"].([]any)
	s.equal("the guest that is gone", []any{first[0].(object)["vmid"], first[0].(object)["address"], first[0].(object)["state"]}, "[105 10.0.0.11 down]")
	for _, vmid := range s.machines(id) {
		if file := s.loaded(vmid); strings.Contains(file, "10.0.0.11") || strings.Contains(file, "10.0.0.12") || strings.Contains(file, ":25\n") {
			t.Errorf("the machine has\n%s", file)
		}
	}
}

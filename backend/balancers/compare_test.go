package balancers

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// texts returns what a comparison has found, by kind.
func (r reply) texts() (out []string) {
	for _, f := range r.body["findings"].([]any) {
		one := f.(object)
		out = append(out, fmt.Sprint(one["kind"], ": ", one["text"]))
	}
	return out
}

// An import has brought older rows. Until the provider has compared them with the machines,
// nothing is changed: not by the job, not by a tenant and not by the provider.
func TestPaused(t *testing.T) {
	s := newStage(t)
	if err := s.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	pool := s.opens(object{"most": 5})
	cert := s.want(201, "ann", "POST", certificates, paperOf(t, nil, "www.example.test").body("shop")).text("id")
	web := s.make(asked(pool, object{"machines": 1})).text("id")
	gone := s.make(asked(pool, object{"name": "gone", "machines": 1})).text("id")
	broken := s.make(asked(pool, object{"name": "broken", "machines": 1})).text("id")
	at := map[string]int{"web": s.machines(web)[0], "gone": s.machines(gone)[0], "broken": s.machines(broken)[0]}
	const compare, resume = platforms + "/c1/compare", platforms + "/c1/resume"

	r := s.want(200, "root", "GET", compare, nil)
	if r.body["paused"] != false || len(r.texts()) != 0 || r.text("seen") == "" {
		t.Errorf("all is as it is stored: %s", r.Body)
	}
	if r := s.want(409, "root", "POST", resume, object{"seen": r.text("seen")}); r.text("code") != "NOT_PAUSED" {
		t.Errorf("nothing rests: %s", r.Body)
	}

	// The file is older than the port 80 of “web”, and than a machine and an address.
	mark := marked.Mark{Kind: marked.Balancer, Plan: "newer", Run: "newer"}
	s.exec(`UPDATE balancer_platforms SET paused = true`, `UPDATE balancers SET listeners = jsonb_set(listeners, '{0,port}', '81') WHERE id = '`+web+`'`,
		`UPDATE public_ips SET owner_id = 'somebody' WHERE owner_id = '`+broken+`'`,
		`DELETE FROM vdc_ipam_allocations WHERE vmid IS NULL AND ip IN ('10.0.0.2', '10.0.0.4')`,
		`INSERT INTO balancer_machines (id, balancer_id, place, connection_id, node, vmid, name, uuid, template_id, state, created_at) VALUES ('m1', 'x', 'a', 'c1', 'pve1', 9100, 'old', 'aa', 't', 'ready', now())`)
	s.gives("front", "v1", "10.0.0.4", "BC:24:11:00:01:44", 105)
	s.lab.Drop(at["gone"])
	s.lab.Put(9050, lab.Guest{Kind: "qemu", Pool: "pxc-balancers", Status: "running", Config: object{"name": "pxc-balancer-newer-a", "tags": "proxcenter-balancer", "description": mark.Notes("x", "")}})
	s.lab.Changes()
	for range 2 {
		s.job()
	}
	if got := s.applied(); len(got) != 0 || !strings.Contains(s.loaded(at["web"]), ":80\n") {
		t.Errorf("the job sent something to %q", got)
	}
	list := s.want(200, "ann", "GET", mine, nil)
	if list.body["offered"] != false || !strings.Contains(list.text("why"), "compared") {
		t.Errorf("the tenant reads %s", list.Body)
	}
	b := s.want(200, "ann", "GET", mine+"/"+web, nil)
	for name, r := range map[string]reply{
		"make": s.ask("ann", "POST", mine, asked(pool, object{"name": "x"})), "change": s.ask("ann", "PUT", mine+"/"+web, object{"version": 1, "name": "x", "listeners": b.body["listeners"]}),
		"renew": s.ask("ann", "POST", mine+"/"+web+"/renew", nil), "continue": s.ask("ann", "POST", mine+"/"+web+"/continue", nil), "delete": s.ask("ann", "DELETE", mine+"/"+web+"?name=web", nil),
		"bring a certificate": s.ask("ann", "POST", certificates, paperOf(t, nil, "a.example.test").body("a")), "change a certificate": s.ask("ann", "PUT", certificates+"/"+cert, object{"name": "b"}), "delete a certificate": s.ask("ann", "DELETE", certificates+"/"+cert, nil),
		"start": s.ask("root", "POST", every+"/"+web+"/start", nil), "prepare": s.ask("root", "POST", platforms+"/c1/prepare", nil), "set": s.ask("root", "PUT", platforms+"/c1", settings()),
	} {
		if r.Code != 409 || r.text("code") != "BALANCERS_PAUSED" {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}

	s.role("looks", "admin.settings.view")
	s.user("lena", "default", "looks", "global", "")
	for user, want := range map[string][2]int{"": {401, 401}, "ann": {403, 403}, "lena": {200, 403}} {
		if a, b := s.ask(user, "GET", compare, nil), s.ask(user, "POST", resume, object{"seen": "x"}); a.Code != want[0] || b.Code != want[1] {
			t.Errorf("%q compares: %d, and lets it go on: %d %s", user, a.Code, b.Code, b.Body)
		}
	}
	r = s.want(200, "root", "GET", compare, nil)
	want := []string{
		"address: 10.0.0.2, an address of the load balancer “web” (Acme), is not reserved any more. It will be again",
		"address: 10.0.0.4, an address of the load balancer “gone” (Acme), belongs to the guest 105 now",
		"broken: The configuration of the load balancer “broken” (Acme) cannot be built: The public address does not belong to this balancer",
		fmt.Sprintf("differs: The machine %d on %s of the load balancer “web” (Acme) runs something else than what is stored. It will get what is stored", at["web"], s.lab.Guest(at["web"]).Node),
		fmt.Sprintf("noMachine: The load balancer “gone” (Acme) has no machine %d any more: Nobody has this number. Renew or delete it", at["gone"]),
		"noMachine: The machine 9100 of a load balancer that is not stored any more is gone too, and will be forgotten",
		"noRow: The machine 9050 “pxc-balancer-newer-a” on pve1 has our mark, and nothing is stored of it. It may still serve somebody. Nothing here will change it",
	}
	if got := slices.Sorted(slices.Values(r.texts())); r.body["paused"] != true || !slices.Equal(got, want) {
		t.Errorf("the comparison has\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if again := s.want(200, "root", "GET", compare, nil); again.text("seen") != r.text("seen") || len(s.applied()) != 0 {
		t.Error("the same twice is not the same")
	}

	// Something changes before the provider has decided.
	for name, change := range map[string]func(){
		"another machine": func() {
			s.lab.Put(9051, lab.Guest{Kind: "qemu", Pool: "pxc-balancers", Config: object{"name": "n", "description": mark.Notes("y", "")}})
		},
		"what a machine runs": func() {
			s.lab.Open(at["web"], func(in *lab.Inside) { in.Loaded = strings.Replace(in.Loaded, "pxc-", "pxc-00000000", 1) })
		},
		"what is stored for it": func() {
			s.exec(`UPDATE balancers SET listeners = jsonb_set(listeners, '{0,port}', '82') WHERE id = '` + web + `'`)
		},
	} {
		seen := s.want(200, "root", "GET", compare, nil).text("seen")
		change()
		if r := s.want(409, "root", "POST", resume, object{"seen": seen}); r.text("code") != "CHANGED" {
			t.Errorf("%s: %s", name, r.Body)
		}
	}
	s.want(400, "root", "POST", resume, object{})
	if !slices.Equal(s.names(`SELECT connection_id FROM balancer_platforms WHERE paused`), []string{"c1"}) || len(s.applied()) != 0 {
		t.Fatal("it goes on without a decision")
	}

	seen := s.want(200, "root", "GET", compare, nil).text("seen")
	others := []string{fmt.Sprint(s.lab.Guest(9050).Config), fmt.Sprint(s.lab.Guest(9051).Config)}
	r = s.want(200, "root", "POST", resume, object{"seen": seen})
	if r.body["paused"] != false || r.body["ready"] != true {
		t.Errorf("then the cluster is %s", r.Body)
	}
	if got := s.names(`SELECT ip || ' ' || mac FROM vdc_ipam_allocations WHERE ip = '10.0.0.2'`); len(got) != 1 {
		t.Errorf("the address of “web” is reserved %q", got)
	}
	if got := s.names(`SELECT id FROM balancer_machines WHERE id = 'm1'`); len(got) != 0 {
		t.Error("a machine that is gone, of a balancer that is gone, still keeps the cluster")
	}
	if got := s.names(`SELECT action || ' ' || status FROM audit_logs WHERE action = 'resume' AND status = 'success'`); len(got) != 1 {
		t.Errorf("the log has %q", got)
	}
	_ = s.pass() // “broken” is an error for the log
	if !strings.Contains(s.loaded(at["web"]), ":82\n") || s.comes(at["web"], "net1", outside, "tcp", 82) != "ACCEPT" || s.comes(at["web"], "net1", outside, "tcp", 80) != "DROP" {
		t.Errorf("the machine has\n%s", s.loaded(at["web"]))
	}
	if now := []string{fmt.Sprint(s.lab.Guest(9050).Config), fmt.Sprint(s.lab.Guest(9051).Config)}; !slices.Equal(now, others) {
		t.Errorf("a machine without a row was changed to %q", now)
	}
	if b = s.want(200, "ann", "GET", mine+"/"+web, nil); b.text("state") != "serving" {
		t.Errorf("it is %s", b.Body)
	}

	// What was found can be put right: with a new machine, or by deleting it.
	s.want(202, "ann", "DELETE", mine+"/"+broken+"?name=broken", nil)
	k8sruns.Of(s.Kit).Wait()
	if r := s.ask("ann", "GET", mine+"/"+broken, nil); r.Code != 404 {
		t.Errorf("the balancer without an address is %s", r.Body)
	}
}

// A file from before balancers has their platform as it was, and brings nothing back. And a
// cluster without settings has nothing to compare.
func TestCompareNothing(t *testing.T) {
	s := newStage(t)
	if r := s.ask("root", "GET", platforms+"/c1/compare", nil); r.Code != 409 || r.text("code") != "NOT_SET" {
		t.Errorf("without settings: %d %s", r.Code, r.Body)
	}
	if r := s.ask("root", "GET", platforms+"/nothing/compare", nil); r.Code != 404 {
		t.Errorf("without the cluster: %d %s", r.Code, r.Body)
	}
	s.opens()
	s.exec(`UPDATE balancer_platforms SET paused = true`)
	// A template that is gone is forgotten, and one of ours without a row is named.
	config := maps.Clone(s.lab.Guest(9001).Config)
	s.lab.Drop(9001)
	config["description"] = marked.Mark{Kind: marked.Template, Plan: "other", Run: "other"}.Notes("x", "")
	s.lab.Put(9005, lab.Guest{Kind: "qemu", Node: "pve2", Pool: "pxc-balancers", Config: config})
	r := s.want(200, "root", "GET", platforms+"/c1/compare", nil)
	if got := r.texts(); len(got) != 2 || !strings.Contains(got[0]+got[1], "The template 9001 on pve2 is gone, and will be forgotten") || !strings.Contains(got[0]+got[1], "The machine 9005") {
		t.Errorf("the comparison has %q", got)
	}
	s.lab.Power("pve1", false)
	if r := s.want(200, "root", "GET", platforms+"/c1/compare", nil); !strings.Contains(fmt.Sprint(r.texts()), "unread: ") {
		t.Errorf("a machine that cannot be read: %q", r.texts())
	}
	s.lab.Power("pve1", true)
	s.want(200, "root", "POST", platforms+"/c1/resume", object{"seen": r.text("seen")})
	if got := s.names(`SELECT vmid::text FROM balancer_templates`); !slices.Equal(got, []string{"9000"}) || s.lab.Guest(9005) == nil {
		t.Errorf("the templates are %q", got)
	}
}

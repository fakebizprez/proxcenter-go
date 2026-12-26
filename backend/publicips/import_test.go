package publicips

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/configbackup"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// jobs lets those of the walls and of the addresses look twice, on a new server.
func (s *stage) jobs() {
	s.Helper()
	defer func(first, every time.Duration) { walls.First, walls.Every = first, every }(walls.First, walls.Every)
	walls.First, walls.Every = time.Millisecond, 100*time.Millisecond
	for range 2 {
		s.restarted()
		walls.Register(s.Kit)
		ctx, stop := context.WithTimeout(s.Context(), time.Second)
		s.Kit.Run(ctx)
		stop()
		s.restarted() // the work of the last one has ended for good
		s.pass()
	}
	configbackup.Register(s.Kit)
	walls.Register(s.Kit)
}

// An import brings back a configuration from before some addresses were put on guests.
// Those keep theirs: nothing changes in the cluster, neither at once nor when the provider
// has looked and lets the walls go on.
func TestImportFromBefore(t *testing.T) {
	const backup, pass = "/api/v1/admin/config-backup/", "correct horse battery"
	s := newStage(t)
	configbackup.Register(s.Kit)
	walls.Register(s.Kit)
	s.guests()
	s.exec(`INSERT INTO vdc_vnets (id, vdc_id, pve_name, zone_name, vxlan_tag) VALUES ('n', 'v1', 'front', 'z', 1)`, `INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s', 'n', '10.0.0.0/24', '10.0.0.1')`)
	// The file knows the wall of one of the guests, but not its public card.
	s.want(200, "root", "PUT", "/connections/c1/guests/lxc/pve2/101/walls", object{"spoofing": object{"on": true}})
	pool := s.pool(nil)
	early := s.take(pool, "203.0.113.10")
	r := apitest.Ask(t, s.Kit, "root", "POST", backup+"export", `{"passphrase": "`+pass+`"}`)
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	file := r.Body.Bytes()

	s.on(early, 100, "public")
	late := s.take(pool, "203.0.113.11")
	s.on(late, 101, "own")
	a, err := s.has(Wish{VDC: "v1", Pool: pool}, front)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Attach(t.Context(), s.Kit, a.ID, front, s.machine(900), Plug{Shared: true}); err != nil {
		t.Fatal(err)
	}
	sends := map[int]lab.Firewalls{} // before the import
	serve := func(when string) {
		t.Helper()
		if did := s.lab.Changes(); len(did) != 0 {
			t.Errorf("%s the cluster is changed: %q", when, did)
		}
		for vmid, from := range map[int]string{100: "203.0.113.10", 101: "203.0.113.11", 900: a.IP.String()} {
			got := s.lab.Leaves(lab.Packet{VMID: vmid, Card: "net1", From: from, To: "203.0.113.1", Proto: "arp"})
			if len(sends) < 3 {
				sends[vmid] = got
			}
			if got == lab.None || got != sends[vmid] {
				t.Errorf("%s the guest %d sends from %s through %v, and through %v before", when, vmid, from, got, sends[vmid])
			}
		}
	}
	s.jobs()
	s.lab.Changes()
	serve("before the import")

	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	part, err := w.CreateFormFile("file", "x.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(file)
	_ = w.WriteField("passphrase", pass)
	_ = w.Close()
	q := httptest.NewRequestWithContext(t.Context(), "POST", backup+"import", &body)
	q.Header.Set("Content-Type", w.FormDataContentType())
	q.AddCookie(apitest.SignIn(t, s.Kit, "root"))
	answer := httptest.NewRecorder()
	if s.Answer(answer, q); answer.Code != 200 {
		t.Fatal(answer.Code, answer.Body)
	}
	if n := one[int](s, `SELECT count(*) FROM guest_walls WHERE state = 'paused'`); n != 3 {
		t.Fatalf("%d walls rest", n)
	}
	s.jobs()
	serve("after the import")
	for id, vmid := range map[string]int{early: 100, late: 101} {
		if r := s.want(200, "ann", "GET", mine+"/"+id, nil); r.text("state") != "attached" || !strings.Contains(r.Body.String(), fmt.Sprint(vmid)) {
			t.Errorf("the tenant sees %s", r.Body)
		}
	}
	if n := one[int](s, `SELECT count(*) FROM public_ips WHERE owner_kind <> ''`); n != 0 {
		t.Error("an address has an owner that the file does not know, so nobody could give it back")
	}

	// Somebody was taking an address off when the file was made. The job does not go on
	// with that either while the walls rest.
	s.exec(`UPDATE public_ip_cards SET state = 'detaching' WHERE vmid = 101`)
	taken := s.lab.Guest(101).Config["net1"]
	s.lab.Change(101, func(g *lab.Guest) { delete(g.Config, "net1") })
	s.pass()
	if did := s.lab.Changes(); len(did) != 0 {
		t.Errorf("the job clears up while walls rest: %q", did)
	}
	s.lab.Change(101, func(g *lab.Guest) { g.Config["net1"] = taken })
	s.exec(`UPDATE public_ip_cards SET state = 'attached' WHERE vmid = 101`)

	const list = "/admin/vdcs/v1/walls"
	s.want(200, "root", "PUT", list, object{"resume": true, "seen": s.want(200, "root", "GET", list, nil).text("seen")})
	if n := one[int](s, `SELECT count(*) FROM guest_walls WHERE state = 'paused' AND vmid IN (100, 101)`); n != 0 {
		t.Fatal("the walls still rest")
	}
	s.jobs()
	serve("once the walls go on")
	s.off(early) // and a person can still do so
}

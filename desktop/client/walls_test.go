package client

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestWalls(t *testing.T) {
	server, db := servertest.StartDB(t)
	c, ctx := trusted(t, server), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	pve := servertest.NewWalled(t)
	a, err := Send[data[struct{ ID string }]](ctx, c, http.MethodPost, "/api/v1/connections", pve.Connection("Lab"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SaveTenant(ctx, Tenant{Name: "Acme", Slug: "acme", Kind: Datacenters}); err != nil {
		t.Fatal(err)
	}
	acme := theTenant(ctx, t, c, "acme")
	servertest.Walled(t, db, acme.ID, a.Data.ID)
	web, shop := Ref{a.Data.ID, "qemu", "pve1", 100}, VDC{ID: "v1"}
	yes, no := true, false

	v, err := c.Walls(ctx, web)
	if err != nil || v.State != WallNone || v.Own.On || !v.MayChange || !v.MayOpen || len(v.Cards) != 1 || v.Cards[0].Card != "net0" || v.Cards[0].Network != "front" {
		t.Fatalf("a guest without a wall %+v %v", v, err)
	}

	// Each order is looked at first, and nothing happens before.
	do := func(o WallOrder, says string) Walls {
		t.Helper()
		pve.Changes()
		look, err := c.LookAtWalls(ctx, web, o)
		if err != nil || !strings.Contains(strings.Join(look.Changes, " "), says) || look.Seen == "" {
			t.Fatalf("the look says %+v %v", look, err)
		}
		if changes := pve.Changes(); len(changes) > 0 {
			t.Fatalf("a look changed %q", changes)
		}
		now, err := c.SetWalls(ctx, web, o, look.Seen)
		if err != nil || len(pve.Changes()) == 0 {
			t.Fatalf("after the look %+v %v", now, err)
		}
		return now
	}
	if v = do(WallOrder{Own: &OwnOrder{On: &yes}}, "10.0.0.3"); v.State != WallHeld || !v.Own.On || !slices.ContainsFunc(v.Cards[0].Uses, func(u WallAddress) bool { return u.Address == "10.0.0.3" && u.Why == "configuration" }) {
		t.Errorf("held %+v", v)
	}
	if v = do(WallOrder{Own: &OwnOrder{Extra: &[]ExtraAddress{{"net0", "10.0.0.9", "shared"}}}}, "10.0.0.9"); len(v.Own.Extra) != 1 || v.Own.Extra[0] != (ExtraAddress{"net0", "10.0.0.9", "shared"}) {
		t.Errorf("with an extra address %+v", v)
	}
	if v = do(WallOrder{Outbound: &OutboundOrder{Blocked: true, Allowed: []AllowedWay{{"198.51.100.0/24", "tcp", "443", "updates"}}}}, "192.0.2.53"); !v.Outbound.Blocked || v.Outbound.Typed != nil || !slices.Equal(v.Outbound.Servers, []string{"192.0.2.53"}) || len(v.Outbound.Allowed) != 1 {
		t.Errorf("blocked %+v", v)
	}
	if v = do(WallOrder{Outbound: &OutboundOrder{Blocked: true, Servers: []string{}}}, ""); v.Outbound.Typed == nil || len(v.Outbound.Servers) != 0 || len(v.Outbound.Allowed) != 0 {
		t.Errorf("blocked without a name server %+v", v)
	}
	if v = do(WallOrder{Outbound: &OutboundOrder{}}, "not blocked any more"); v.Outbound.Blocked || !v.Own.On {
		t.Errorf("not blocked %+v", v)
	}
	_, err = c.LookAtWalls(ctx, web, WallOrder{Own: &OwnOrder{Extra: &[]ExtraAddress{{"net0", "10.0.0.1", ""}}}})
	refusedWith(t, err, http.StatusBadRequest, "gateway")

	// Something changes between the look and the order.
	off := WallOrder{Own: &OwnOrder{On: &no}}
	look, err := c.LookAtWalls(ctx, web, off)
	if err != nil {
		t.Fatal(err)
	}
	pve.Wall(100, map[string]any{"dhcp": 0})
	pve.Changes()
	var changed *WallsChanged
	if _, err = c.SetWalls(ctx, web, off, look.Seen); !errors.As(err, &changed) || changed.Seen == look.Seen || len(changed.Changes) == 0 {
		t.Errorf("an old look: %+v %v", changed, err)
	}
	if calls := pve.Changes(); len(calls) > 0 {
		t.Errorf("an old look changed %q", calls)
	}
	if v, err = c.SetWalls(ctx, web, off, changed.Seen); err != nil || v.Own.On {
		t.Errorf("after another look %+v %v", v, err)
	}

	// The list of the datacenter, and what the provider decides there.
	do(WallOrder{Own: &OwnOrder{On: &yes}}, "10.0.0.3")
	l, err := c.VDCWalls(ctx, shop)
	if err != nil || !l.Automatic || len(l.Guests) != 3 || l.Guests[0].Name != "web" || l.Guests[0].State != WallHeld || !l.Guests[0].Own || l.Guests[1].State != WallNone || l.Resting() != 0 {
		t.Fatalf("the list %+v %v", l, err)
	}
	if err := c.HoldNew(ctx, shop, false); err != nil {
		t.Fatal(err)
	}
	if l, err = c.VDCWalls(ctx, shop); err != nil || l.Automatic {
		t.Errorf("after the switch %+v %v", l, err)
	}
	if _, err := db.Exec(ctx, `UPDATE guest_walls SET state = 'paused', shown = NULL`); err != nil {
		t.Fatal(err)
	}
	if l, err = c.VDCWalls(ctx, shop); err != nil || l.Resting() != 1 {
		t.Errorf("after an import %+v %v", l, err)
	}
	refusedWith(t, c.ResumeWalls(ctx, shop, l.Seen), http.StatusConflict, "has not looked")
	if _, err := db.Exec(ctx, `UPDATE guest_walls SET shown = '{"state": "paused", "changes": ["net0 may send from 10.0.0.5, too."]}'`); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, c.ResumeWalls(ctx, shop, l.Seen), http.StatusConflict, "Look at the list first")
	if l, err = c.VDCWalls(ctx, shop); err != nil || len(l.Guests[0].Changes) != 1 {
		t.Fatalf("what waits %+v %v", l, err)
	}
	if err := c.ResumeWalls(ctx, shop, l.Seen); err != nil {
		t.Error(err)
	}
	if l, err = c.VDCWalls(ctx, shop); err != nil || l.Resting() != 0 {
		t.Errorf("after they went on %+v %v", l, err)
	}

	// A tenant may put a wall up and not take it away, and has no say in the list.
	bob := memberOf(t, c, acme, "bob@example.test", "role_tenant_admin")
	box := Ref{a.Data.ID, "lxc", "pve1", 101}
	if v, err = bob.SetWalls(ctx, box, WallOrder{Own: &OwnOrder{On: &yes}}, ""); err != nil || v.MayOpen || !v.MayChange {
		t.Errorf("a tenant puts one up: %+v %v", v, err)
	}
	if _, err = bob.LookAtWalls(ctx, box, off); !Forbidden(err) {
		t.Errorf("a tenant takes one away: %v", err)
	}
	if _, err = bob.VDCWalls(ctx, shop); !Forbidden(err) {
		t.Errorf("a tenant reads the list of the provider: %v", err)
	}
	if err = bob.HoldNew(ctx, shop, true); !Forbidden(err) {
		t.Errorf("a tenant decides about new guests: %v", err)
	}
	vic := memberOf(t, c, acme, "vic@example.test", "role_tenant_viewer")
	if v, err = vic.Walls(ctx, box); err != nil || v.MayChange {
		t.Errorf("a viewer reads %+v %v", v, err)
	}
	if _, err = vic.LookAtWalls(ctx, box, WallOrder{Own: &OwnOrder{On: &yes}}); !Forbidden(err) {
		t.Errorf("a viewer orders: %v", err)
	}
	if pve.Guest(101).Status != "running" || pve.Leaves(lab.Packet{VMID: 101, From: "10.0.0.3", To: "10.0.0.1", Proto: "tcp", Port: 443}) != lab.None {
		t.Error("the container can pass for the machine")
	}
}

package client

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// addressed is a provider with the cluster of NewAddressed and the datacenter "Shop" of
// the tenant Acme. main is a pool that fits, and is not made yet.
func addressed(t *testing.T) (c *Client, db *pgxpool.Pool, way *servertest.Shaky, pve *lab.Cluster, acme Tenant, main PublicPool) {
	t.Helper()
	server, db := servertest.StartAddressed(t)
	way, pve = servertest.NewShaky(t, server), servertest.NewAddressed(t)
	c, ctx := trusted(t, way.Server), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	made, err := Send[data[struct{ ID string }]](ctx, c, http.MethodPost, "/api/v1/connections", pve.Connection("lab"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SaveTenant(ctx, Tenant{Name: "Acme", Slug: "acme", Kind: Datacenters}); err != nil {
		t.Fatal(err)
	}
	acme = theTenant(ctx, t, c, "acme")
	servertest.Walled(t, db, acme.ID, made.Data.ID)
	return c, db, way, pve, acme, PublicPool{Name: "Main", Cluster: made.Data.ID, Network: "vmbr1", VLAN: new(200), CIDR: "203.0.113.0/24", Gateway: "203.0.113.1", First: "203.0.113.10", Last: "203.0.113.20", Reserved: []string{"203.0.113.15"}, DNS: []string{"192.0.2.53"}, RestHours: 48}
}

// assign puts an address on the machine web.
func assign(t *testing.T, c *Client, p PublicPool, address string) string {
	t.Helper()
	return servertest.Assign(t, func(method, path string, body any) (map[string]any, error) {
		a, err := Send[data[map[string]any]](t.Context(), c, method, path, body)
		return a.Data, err
	}, p.ID, address, 100)
}

// The provider's side of public addresses, against a cluster that keeps state.
func TestPublicPools(t *testing.T) {
	c, db, way, pve, acme, p := addressed(t)
	ctx := t.Context()
	wrong := p
	wrong.Gateway = "192.0.2.1"
	refusedWith(t, c.SavePublicPool(ctx, c.Once(nil), wrong), http.StatusBadRequest, "The gateway is an address of the network")
	way.Loses("/public-ip-pools", 1, true)
	if err := c.SavePublicPool(ctx, c.Once(nil), p); err != nil {
		t.Fatal(err)
	}
	all, err := c.PublicPools(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("%+v %v", all, err)
	}
	// .10 to .20 without the reserved one, that of the router and that of the node.
	if v := all[0]; v.Free != 8 || v.Used != 0 || v.Problem != "" || v.Paused || v.Looked == nil || !slices.Equal(v.MissingOn, []string{"pve2"}) || !slices.Equal(v.Reserved, p.Reserved) || !slices.Equal(v.DNS, p.DNS) || v.RestHours != 48 || v.VLAN == nil || *v.VLAN != 200 {
		t.Errorf("the pool is %+v", v)
	}
	p = all[0]
	one, err := c.PublicPool(ctx, p.ID)
	if err != nil || len(one.Found) != 2 || one.Found[0].Address != "203.0.113.12" || one.Found[0].Name != "router" || one.Found[1].Kind != "node" || len(one.Strays) != 1 || one.Strays[0].Name != "app" || one.Strays[0].Card != "net1" || len(one.Grants) != 0 {
		t.Errorf("%+v %v", one, err)
	}

	if err := c.GrantPublic(ctx, p, "v1", 2); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, c.GrantPublic(ctx, p, "nobody", 2), http.StatusNotFound, "no such virtual datacenter")
	began := time.Now()
	id := assign(t, c, p, "203.0.113.10")
	if one, err = c.PublicPool(ctx, p.ID); err != nil || one.Used != 1 || len(one.Grants) != 1 || one.Grants[0].Used != 1 || one.Grants[0].Most != 2 || one.Grants[0].VDCName != "Shop" || one.Grants[0].TenantName != "Acme" {
		t.Errorf("%+v %v", one, err)
	}
	now, more, err := c.PublicHolders(ctx, p)
	if err != nil || more || len(now) != 1 || now[0].ID != id || now[0].State != "attached" || now[0].VDCName != "Shop" || now[0].TakenBy != "ada@example.test" || now[0].GivenBackAt != nil || now[0].Note != "shop" || now[0].Holder != "" || len(now[0].Cards) != 1 || now[0].Cards[0].Name != "web" || now[0].Cards[0].Card != "net1" {
		t.Fatalf("%+v %v", now, err)
	}
	if a, err := c.PublicAddress(ctx, now[0].VDC, id); err != nil || a.Guest != "web" || a.On == nil || a.On.VMID != 100 || a.On.Card != "net1" || len(a.Problems) != 0 {
		t.Errorf("%+v %v", a, err)
	}
	hourAgo := began.Add(-time.Hour)
	if then, _, err := c.PublicHistory(ctx, p, "", &hourAgo); err != nil || len(then) != 0 {
		t.Errorf("an hour ago %+v %v", then, err)
	}
	refusedWith(t, c.RevokePublic(ctx, p, "v1"), http.StatusConflict, "203.0.113.10")
	refusedWith(t, c.DeletePublicPool(ctx, p), http.StatusConflict, "203.0.113.10")

	// A guest with an address, and what does not go with it.
	web := Ref{p.Cluster, "qemu", "pve1", 100}
	refusedWith(t, c.Move(ctx, web, "pve2"), http.StatusConflict, "does not have that network")

	// Nobody can ask the node any more.
	refusedWith(t, c.SettlePublic(ctx, p, now[0], "203.0.113.11"), http.StatusBadRequest, "Type the address 203.0.113.10")
	refusedWith(t, c.SettlePublic(ctx, p, now[0], "203.0.113.10"), http.StatusConflict, "still has the card")
	pve.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if strings.Contains(path, "/100/") {
			return &lab.Trouble{Status: 595, Message: "No route to host"}
		}
		return nil
	}
	if err := c.LookAtPublicPool(ctx, p); err != nil {
		t.Error(err)
	}
	if one, err = c.PublicPool(ctx, p.ID); err != nil || !strings.Contains(one.Problem, "web") {
		t.Errorf("a look that does not see everything: %+v %v", one, err)
	}
	if err := c.SettlePublic(ctx, p, now[0], "203.0.113.10"); err != nil {
		t.Fatal(err)
	}
	if now, _, err = c.PublicHolders(ctx, p); err != nil || len(now) != 1 || now[0].State != "held" {
		t.Errorf("settled %+v %v", now, err)
	}
	pve.Trouble = nil
	if err := c.tell(ctx, http.MethodDelete, "/api/v1/vdcs/v1/public-ips/"+id, nil); err != nil {
		t.Fatal(err)
	}
	if past, _, err := c.PublicHistory(ctx, p, "203.0.113.10", nil); err != nil || len(past) != 1 || past[0].State != "resting" || past[0].GivenBackAt == nil || past[0].GivenBackBy != "ada@example.test" || past[0].Rests == nil {
		t.Errorf("%+v %v", past, err)
	}

	// An address of a balancer is on machines that its tenant does not see.
	servertest.Balanced(t, db, p.ID, p.Cluster)
	if now, _, err = c.PublicHistory(ctx, p, "203.0.113.11", nil); err != nil || len(now) != 1 || now[0].Holder != "balancer" || len(now[0].Cards) != 2 || now[0].Cards[1].VMID != 121 || now[0].Cards[1].State != "attaching" || len(now[0].Cards[1].Problems) != 1 {
		t.Errorf("the address of a balancer is %+v %v", now, err)
	}
	for _, sql := range []string{`DELETE FROM public_ip_cards`, `DELETE FROM public_ips WHERE id = 'lb'`} {
		if _, err := db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}

	bob := memberOf(t, c, acme, "bob@example.test", "role_tenant_admin")
	_, err = bob.PublicPools(ctx)
	refusedWith(t, err, http.StatusForbidden, "")
	_, _, err = bob.PublicHolders(ctx, p)
	refusedWith(t, err, http.StatusForbidden, "")
	refusedWith(t, bob.SettlePublic(ctx, p, now[0], "203.0.113.10"), http.StatusForbidden, "")
	refusedWith(t, bob.GrantPublic(ctx, p, "v1", 9), http.StatusForbidden, "")

	p.Name, p.VLAN = "Other", new(201)
	if err := c.SavePublicPool(ctx, nil, p); err != nil {
		t.Errorf("a change when nobody has an address: %v", err)
	}
	p.Name = "Third" // with what was read before
	if err := c.SavePublicPool(ctx, nil, p); !PublicPoolChanged(err) {
		t.Errorf("a change of a pool that is another one by now: %v", err)
	}
	if err := c.RevokePublic(ctx, p, "v1"); err != nil {
		t.Error(err)
	}
	if err := c.DeletePublicPool(ctx, p); err != nil {
		t.Error(err)
	}
}

// The deletion of a guest says that its virtual datacenter keeps the public address.
func TestDeletionTellsOfAddress(t *testing.T) {
	c, _, _, pve, _, p := addressed(t)
	ctx := t.Context()
	if err := c.SavePublicPool(ctx, c.Once(nil), p); err != nil {
		t.Fatal(err)
	}
	all, err := c.PublicPools(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("%+v %v", all, err)
	}
	if err := c.GrantPublic(ctx, all[0], "v1", 2); err != nil {
		t.Fatal(err)
	}
	assign(t, c, all[0], "203.0.113.10")
	pve.Purges = true
	for _, vmid := range []int{100, 102} {
		pve.Change(vmid, func(g *lab.Guest) { g.Status = "stopped" })
	}
	if notice, err := c.Delete(ctx, Ref{p.Cluster, "qemu", "pve1", 102}); err != nil || notice != "" {
		t.Errorf("without an address: %q %v", notice, err)
	}
	if notice, err := c.Delete(ctx, Ref{p.Cluster, "qemu", "pve1", 100}); err != nil || !strings.Contains(notice, "203.0.113.10") || !strings.Contains(notice, "still costs") {
		t.Errorf("with one: %q %v", notice, err)
	}
}

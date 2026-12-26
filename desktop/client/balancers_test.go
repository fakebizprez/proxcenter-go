package client

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// The provider's side of the load balancers of tenants, on a stand-in cluster.
func TestBalancerPlatforms(t *testing.T) {
	s := servertest.StartBalancing(t)
	c, ctx := trusted(t, s.Server), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	// only reads the settings of the one cluster.
	only := func() BalancerPlatform {
		t.Helper()
		all, err := c.BalancerPlatforms(ctx)
		if err != nil || len(all) != 1 {
			t.Fatalf("%+v %v", all, err)
		}
		return all[0]
	}
	p := only()
	if p.Name != "lab" || p.Set || p.Ready || p.Pool != "pxc-balancers" || p.First != 9000 || p.Most != 3 {
		t.Errorf("before anybody set it: %+v", p)
	}
	_, err := c.PrepareBalancers(ctx, p)
	refusedWith(t, err, http.StatusConflict, "Say first where the machines of balancers stand")
	_, err = c.BalancerPreparation(ctx, p.Cluster, 0)
	refusedWith(t, err, http.StatusNotFound, "Nobody has made a template")

	// What the cluster can give, by what the storages take.
	ground, err := c.BalancerGround(ctx, p.Cluster)
	if err != nil || !slices.Equal(ground.Nodes, []string{"pve1", "pve2"}) || !slices.Contains(ground.Bridges, "vmbr0") || slices.Contains(ground.Bridges, "front") ||
		!slices.Equal(ground.Disks, []string{"disks"}) || !slices.Equal(ground.Images, []string{"local"}) || !slices.Equal(ground.Snippets, []string{"local"}) {
		t.Errorf("%+v %v", ground, err)
	}
	p.Offered, p.Nodes, p.Storage, p.Images, p.Snippets, p.Network.Bridge = true, []string{"pve1", "pve2"}, "disks", "local", "nothing", "vmbr0"
	refusedWith(t, c.SaveBalancerPlatform(ctx, p), http.StatusBadRequest, "The cluster has no storage “nothing”")
	p.Snippets = "local"
	p.Network.Address, p.Network.Gateway, p.Network.DNS = "10.9.0.5/24", "10.9.0.1", []string{"10.9.0.1"}
	if err := c.SaveBalancerPlatform(ctx, p); err != nil {
		t.Fatal(err)
	}
	if got := only(); !got.Set || got.Ready || got.Why != "There is no template for pve1, pve2" || got.Network.Address != "10.9.0.5/24" || !slices.Equal(got.Network.DNS, p.Network.DNS) {
		t.Errorf("%+v", got)
	}

	// Without a way into the internet the work waits, can be stopped, and is taken back.
	ended := func(want string) KubeRun {
		t.Helper()
		for end := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
			r, err := c.BalancerPreparation(ctx, p.Cluster, 0)
			if err != nil || time.Now().After(end) || r.Status != "running" && r.Status != want {
				t.Fatalf("%+v %v, want %s", r, err, want)
			}
			if r.Status == want {
				return r
			}
		}
	}
	s.Offline.Store(true)
	if id, err := c.PrepareBalancers(ctx, p); err != nil || id == "" {
		t.Fatalf("%q %v", id, err)
	}
	_, err = c.PrepareBalancers(ctx, p)
	refusedWith(t, err, http.StatusConflict, "going on already")
	if err := c.ChangeBalancerPreparation(ctx, p.Cluster, StopRun); err != nil {
		t.Fatal(err)
	}
	if r := ended("stopped"); !r.CanUndo || !r.CanGoOn {
		t.Errorf("%+v", r)
	}
	if err := c.ChangeBalancerPreparation(ctx, p.Cluster, UndoRun); err != nil {
		t.Fatal(err)
	}
	ended("undone")
	s.Offline.Store(false)
	if _, err := c.PrepareBalancers(ctx, p); err != nil {
		t.Fatal(err)
	}
	r := ended("done")
	if len(r.Steps) != 5 || len(r.Lines) == 0 {
		t.Errorf("%+v", r)
	}
	if later, err := c.BalancerPreparation(ctx, p.Cluster, r.Lines[len(r.Lines)-1].Number); err != nil || len(later.Lines) != 0 {
		t.Errorf("after the last line: %+v %v", later.Lines, err)
	}
	if p = only(); !p.Ready || len(p.Templates) != 2 || !p.Templates[0].Ours || p.Templates[0].Versions["haproxy"] == "" || p.Templates[0].Made.IsZero() || len(p.Own()) != 0 {
		t.Errorf("%+v", p)
	}

	// How many one datacenter may have.
	two := 2
	if err := c.LimitBalancers(ctx, "v1", &two); err != nil {
		t.Fatal(err)
	}
	if p = only(); len(p.Limits) != 1 || p.Limits[0] != (BalancerLimit{VDC: "v1", Name: "Shop", Tenant: "Acme", Most: 2}) {
		t.Errorf("%+v", p.Limits)
	}
	if err := c.LimitBalancers(ctx, "v1", nil); err != nil {
		t.Fatal(err)
	}
	if p = only(); len(p.Limits) != 0 {
		t.Errorf("%+v", p.Limits)
	}

	// A tenant makes one, and the provider sees where it stands.
	ann := memberOf(t, c, theTenant(ctx, t, c, "acme"), "ann@example.test", "role_tenant_admin")
	if _, err := Send[struct{}](ctx, ann, http.MethodPost, "/api/v1/vdcs/v1/balancers", s.Order("web", 2)); err != nil {
		t.Fatal(err)
	}
	state := func(want string) TenantBalancer {
		t.Helper()
		for end := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
			all, err := c.TenantBalancers(ctx)
			if err != nil || len(all) != 1 || time.Now().After(end) {
				t.Fatalf("%+v %v, want %s", all, err, want)
			}
			if all[0].State == want {
				return all[0]
			}
		}
	}
	b := state("serving")
	if b.Tenant != "Acme" || b.VDCName != "Shop" || b.Address() != "203.0.113.10" || len(b.Guests) != 2 || b.Guests[0].VMID == 0 || b.Guests[0].Node == b.Guests[1].Node || b.Newer || len(b.Log) != 0 ||
		b.Guests[0].Holds == b.Guests[1].Holds || b.Guests[0].How != "serves" {
		t.Errorf("%+v", b)
	}
	in, err := c.TenantBalancer(ctx, b.ID)
	if err != nil || in.Work == nil || in.Work.Status != "done" || len(in.Log) == 0 || len(in.Work.Steps) == 0 {
		t.Errorf("%+v %v", in, err)
	}
	refusedWith(t, c.StartBalancer(ctx, b), http.StatusConflict, "No machine of this load balancer is off")
	// A new machine may get the number of an old one, but never its identifier.
	identity := func(g BalancerGuest) any { return s.Lab.Guest(g.VMID).Config["smbios1"] }
	before := []any{identity(b.Guests[0]), identity(b.Guests[1])}
	if err := c.RenewBalancer(ctx, b); err != nil {
		t.Fatal(err)
	}
	if now := state("serving"); len(now.Guests) != 2 || slices.Contains(before, identity(now.Guests[0])) || slices.Contains(before, identity(now.Guests[1])) {
		t.Errorf("after the renewal: %+v", now.Guests)
	}
	refusedWith(t, c.ContinueBalancer(ctx, b), http.StatusConflict, "")

	// After an import nothing goes on until somebody has looked.
	found, err := c.CompareBalancers(ctx, p.Cluster)
	if err != nil || found.Paused || found.Seen == "" || len(found.Findings) != 0 {
		t.Errorf("%+v %v", found, err)
	}
	if _, err := s.DB.Exec(ctx, `UPDATE balancer_platforms SET paused = true`); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, c.SaveBalancerPlatform(ctx, p), http.StatusConflict, "Balancers rest")
	b = state("serving")
	s.Lab.Drop(b.Guests[0].VMID)
	if err := c.ResumeBalancers(ctx, p.Cluster, found.Seen); !ComparedBefore(err) || !strings.Contains(err.Error(), "Something has changed") {
		t.Errorf("an old look: %v", err)
	}
	if found, err = c.CompareBalancers(ctx, p.Cluster); err != nil || !found.Paused || len(found.Findings) != 1 || found.Findings[0].Kind != "noMachine" || found.Findings[0].VMID != b.Guests[0].VMID {
		t.Fatalf("%+v %v", found, err)
	}
	if err := c.ResumeBalancers(ctx, p.Cluster, found.Seen); err != nil {
		t.Fatal(err)
	}
	if only().Paused {
		t.Error("it still rests")
	}

	// Nobody else.
	for what, f := range map[string]func(context.Context) error{
		"the clusters":  func(ctx context.Context) error { _, err := ann.BalancerPlatforms(ctx); return err },
		"the settings":  func(ctx context.Context) error { return ann.SaveBalancerPlatform(ctx, p) },
		"the template":  func(ctx context.Context) error { _, err := ann.PrepareBalancers(ctx, p); return err },
		"its log":       func(ctx context.Context) error { _, err := ann.BalancerPreparation(ctx, p.Cluster, 0); return err },
		"taking back":   func(ctx context.Context) error { return ann.ChangeBalancerPreparation(ctx, p.Cluster, UndoRun) },
		"a limit":       func(ctx context.Context) error { return ann.LimitBalancers(ctx, "v1", nil) },
		"all balancers": func(ctx context.Context) error { _, err := ann.TenantBalancers(ctx); return err },
		"one of them":   func(ctx context.Context) error { _, err := ann.TenantBalancer(ctx, b.ID); return err },
		"starting":      func(ctx context.Context) error { return ann.StartBalancer(ctx, b) },
		"comparing":     func(ctx context.Context) error { _, err := ann.CompareBalancers(ctx, p.Cluster); return err },
		"going on":      func(ctx context.Context) error { return ann.ResumeBalancers(ctx, p.Cluster, "x") },
	} {
		t.Run(what, func(t *testing.T) { refusedWith(t, f(ctx), http.StatusForbidden, "") })
	}
}

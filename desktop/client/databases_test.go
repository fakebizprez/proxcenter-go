package client

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// The provider's side of the databases of tenants, on a stand-in for a cluster with the
// operator.
func TestDatabasePlatforms(t *testing.T) {
	serving := servertest.StartServing(t)
	way := servertest.NewShaky(t, serving.Server)
	c, ctx := trusted(t, way.Server), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	p := DatabasePlatform{Name: "Main", Cluster: "one", Storage: "slow", Target: "store", Versions: []string{"18"}, Instances: []int{1, 3}, Sizes: []DatabaseSize{{"small", 1, 2048}}, Days: 7, KeepDays: 14,
		Addresses: DatabaseAddresses{Range: "10.0.0.64/28", CIDR: "10.0.0.0/24", Gateway: "10.0.0.1"}}
	p.Allow.Shared = []string{"192.0.2.10"}
	found, err := c.CheckDatabasePlatform(ctx, p)
	if err != nil || len(found.Problems) != 1 || !strings.Contains(found.Problems[0].Text, "slow") || found.Nodes != 3 {
		t.Fatalf("%+v %v", found, err)
	}
	var unfit *Unfit
	if _, err := c.SaveDatabasePlatform(ctx, c.Once(nil), p); !errors.As(err, &unfit) || len(unfit.Problems) != 1 || errors.As(err, new(*Unsure)) {
		t.Errorf("a cluster that lacks something: %v", err)
	}
	p.Storage = "fast"
	way.Loses("/database-platforms", 1, true)
	made, err := c.SaveDatabasePlatform(ctx, c.Once(nil), p)
	if err != nil || made.ID == "" || made.ClusterName != "one" || made.TargetName != "store" || made.AddOn == nil || made.AddOn.Run == "" {
		t.Fatalf("%+v %v", made, err)
	}
	if all, err := c.DatabasePlatforms(ctx); err != nil || len(all) != 1 {
		t.Fatalf("%+v %v", all, err)
	}
	for end := time.Now().Add(time.Minute); made.AddOn.Status != "installed"; time.Sleep(20 * time.Millisecond) {
		if made, err = c.DatabasePlatform(ctx, made.ID); err != nil || time.Now().After(end) {
			t.Fatalf("%+v %v", made.AddOn, err)
		}
	}
	if made.Check == nil || len(made.Check.Problems) != 0 || !slices.Equal(made.Allow.Shared, p.Allow.Shared) || made.Addresses != p.Addresses {
		t.Errorf("%+v", made)
	}
	made.KeepDays = 30
	if _, err := c.SaveDatabasePlatform(ctx, nil, made); err != nil {
		t.Error(err)
	}

	room := DatabaseRoom{Databases: 3, VCPUs: 8, MemoryMB: 16384, StorageGB: 100}
	if err := c.GrantDatabases(ctx, made, "shop", room); err != nil {
		t.Fatal(err)
	}
	ann := memberOf(t, c, theTenant(ctx, t, c, "acme"), "ann@example.test", "role_tenant_admin")
	order := func(name string) {
		t.Helper()
		if _, err := Send[struct{}](ctx, ann, http.MethodPost, "/api/v1/vdcs/shop/databases", map[string]any{"platform": made.ID, "name": name, "version": "18", "size": "small", "storageGb": 20, "instances": 1}); err != nil {
			t.Fatal(err)
		}
	}
	// until waits for a state of the only database.
	until := func(state string) TenantDatabase {
		t.Helper()
		for end := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
			all, err := c.TenantDatabases(ctx, made)
			if err != nil || len(all) != 1 {
				t.Fatalf("%+v %v", all, err)
			}
			if all[0].State == state {
				return all[0]
			}
			if time.Now().After(end) {
				d, _ := c.DatabaseInside(ctx, made, all[0].ID)
				t.Fatalf("it is %+v, want %s: %+v", all[0], state, d.Run)
			}
		}
	}
	order("orders")
	d := until("ready")
	if d.Name != "orders" || d.Owner.VDCName != "Shop" || d.Owner.TenantName != "Acme" || d.Over {
		t.Errorf("%+v", d)
	}
	in, err := c.DatabaseInside(ctx, made, d.ID)
	if err != nil || in.Host != "10.0.0.64" || in.Size.Name != "small" || in.Serving != 1 || in.ClusterName != "one" || in.Namespace == "" || in.UID == "" || in.Run == nil || len(in.Run.Lines) == 0 {
		t.Errorf("%+v %v", in, err)
	}
	if got, err := c.DatabasePlatform(ctx, made.ID); err != nil || got.Databases != 1 || len(got.Grants) != 1 || got.Grants[0].Used.StorageGB != 20 || got.Grants[0].DatabaseRoom != room || got.KeepDays != 30 {
		t.Errorf("%+v %v", got, err)
	}
	_, err = c.DeleteDatabasePlatform(ctx, made)
	refusedWith(t, err, http.StatusConflict, "orders")
	_, err = c.RevokeDatabases(ctx, made, "shop")
	refusedWith(t, err, http.StatusConflict, "orders")

	// It is not lost, so nobody can say that it is gone. Taking it over writes it again.
	refusedWith(t, c.SettleDatabase(ctx, made, d, false, false), http.StatusConflict, "is where it was")
	if err := c.SettleDatabase(ctx, made, d, true, false); err != nil {
		t.Error(err)
	}
	d = until("ready")

	// The name guards the deletion, and what it leaves goes only with its date.
	refusedWith(t, c.DeleteDatabase(ctx, made, TenantDatabase{ID: d.ID, Name: "other"}, false), http.StatusBadRequest, "")
	if err := c.DeleteDatabaseBackups(ctx, made, d); err == nil {
		t.Error("removed the backups of a database that is there")
	}
	if err := c.DeleteDatabase(ctx, made, d, false); err != nil {
		t.Fatal(err)
	}
	if d = until(DatabaseKept); d.KeptUntil == nil || d.Over {
		t.Fatalf("%+v", d)
	}
	wrong := d
	other := d.KeptUntil.Add(time.Hour)
	wrong.KeptUntil = &other
	refusedWith(t, c.DeleteDatabaseBackups(ctx, made, wrong), http.StatusConflict, "")
	if err := c.DeleteDatabaseBackups(ctx, made, d); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
		if all, err := c.TenantDatabases(ctx, made); err != nil || time.Now().After(end) {
			t.Fatalf("%+v %v", all, err)
		} else if len(all) == 0 {
			break
		}
	}

	_, err = ann.DatabasePlatforms(ctx)
	refusedWith(t, err, http.StatusForbidden, "")
	refusedWith(t, ann.GrantDatabases(ctx, made, "shop", room), http.StatusForbidden, "")
	refusedWith(t, ann.DeleteDatabase(ctx, made, d, true), http.StatusForbidden, "")
	if left, err := c.RevokeDatabases(ctx, made, "shop"); err != nil || len(left) > 0 {
		t.Errorf("%v %v", left, err)
	}
	if left, err := c.DeleteDatabasePlatform(ctx, made); err != nil || len(left) > 0 {
		t.Errorf("%v %v", left, err)
	}
}

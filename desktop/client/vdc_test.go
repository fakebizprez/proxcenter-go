package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// stage has a tenant with one virtual datacenter.
func stage(t *testing.T) (*Client, *servertest.Cluster, Tenant, VDC) {
	t.Helper()
	c, pve, cluster := signedIn(t)
	ctx := t.Context()
	pve.Room()
	if err := c.SaveTenant(ctx, Tenant{Name: "Acme", Slug: "acme", Kind: Datacenters}); err != nil {
		t.Fatal(err)
	}
	acme := theTenant(ctx, t, c, "acme")
	cpus, memory := 8, 16384
	if err := c.SaveVDC(ctx, VDC{Tenant: acme.ID, Cluster: cluster, Name: "Lab", Slug: "lab", Nodes: []string{"pve1"}, Storage: "ceph", Edge: "tenant", Processors: Processors{Mode: "unrestricted", Advanced: true},
		Limits: &Limits{CPUs: &cpus, Memory: &memory}, VLANs: []VLANs{{"vmbr0", 100, 110}}}); err != nil {
		t.Fatal(err)
	}
	return c, pve, acme, only(t.Context(), t, c)
}

// only returns the one datacenter there is.
func only(ctx context.Context, t *testing.T, c *Client) VDC {
	t.Helper()
	all, err := c.VDCs(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("datacenters %+v %v", all, err)
	}
	return all[0]
}

func TestVDC(t *testing.T) {
	c, pve, acme, lab := stage(t)
	ctx := t.Context()
	if lab.TenantName != "Acme" || lab.Pool != "vdc-acme-lab" || !lab.Enabled || lab.Limits == nil || *lab.Limits.CPUs != 8 || lab.Limits.Guests != nil || len(lab.VLANs) != 1 || !slices.Equal(lab.Nodes, []string{"pve1"}) {
		t.Errorf("%+v", lab)
	}
	refusedWith(t, c.SaveVDC(ctx, VDC{Tenant: acme.ID, Cluster: lab.Cluster, Name: "Two", Slug: "two", Nodes: []string{"pve1"}, Storage: "ceph", Edge: "tenant"}), http.StatusConflict, "already")
	refusedWith(t, c.DeleteTenant(ctx, acme), http.StatusConflict, "vDC")

	guests := 5
	speed := 1000
	if err := c.SavePolicy(ctx, lab.Cluster, Policy{Name: "Gold", Storage: "ceph", Reads: &speed}); err != nil {
		t.Fatal(err)
	}
	ground, err := c.GroundOf(ctx, lab.Cluster, lab.ID)
	if err != nil || !slices.Contains(ground.Nodes, "pve2") || !slices.Contains(ground.Trunks, "vmbr0") || len(ground.Policies) != 1 {
		t.Fatalf("ground %+v %v", ground, err)
	}
	lab.Name, lab.Nodes, lab.Limits.Guests, lab.Policies = "Laboratory", []string{"pve1", "pve2"}, &guests, []PolicyShare{{ID: ground.Policies[0].ID}}
	lab.Bridges, lab.Libraries = []SharedBridge{{"vmbr0", "Office"}}, []Library{{Storage: "isos"}}
	if err := c.SaveVDC(ctx, lab); err != nil {
		t.Fatal(err)
	}
	got := only(ctx, t, c)
	if got.Name != "Laboratory" || len(got.Nodes) != 2 || *got.Limits.Guests != 5 || len(got.Policies) != 1 || got.Policies[0].Name != "Gold" || len(got.Bridges) != 1 || len(got.Libraries) != 1 {
		t.Errorf("changed %+v", got)
	}
	policies, err := c.Policies(ctx, lab.Cluster)
	if err != nil || policies[0].VDCs != 1 {
		t.Errorf("policies %+v %v", policies, err)
	}
	refusedWith(t, c.DeletePolicy(ctx, lab.Cluster, policies[0]), http.StatusConflict, "")
	if disks, other, err := c.Outdated(ctx, lab.Cluster, policies[0]); err != nil || disks != 0 || other != 0 {
		t.Errorf("disks %d %d %v", disks, other, err)
	}
	if changed, failed, err := c.ApplyPolicy(ctx, lab.Cluster, policies[0]); err != nil || changed != 0 || failed != 0 {
		t.Errorf("applied %d %d %v", changed, failed, err)
	}
	if err := c.Count(ctx, lab); err != nil {
		t.Error(err)
	}
	if _, err := c.Usage(ctx, lab, time.Now().AddDate(0, 0, -30), "day"); err != nil {
		t.Error(err)
	}
	if raw, err := c.UsageFile(ctx, lab, time.Now().AddDate(0, 0, -30), "day"); err != nil || !strings.Contains(string(raw), "vcpus") {
		t.Errorf("file %q %v", raw, err)
	}

	if err := c.SetMoveRules(ctx, MoveRules{AtOnce: 3, Bandwidth: 50}); err != nil {
		t.Error(err)
	}
	if v, err := c.MoveRules(ctx); err != nil || v != (MoveRules{AtOnce: 3, Bandwidth: 50}) {
		t.Errorf("rules %+v %v", v, err)
	}
	if v, err := c.Relocations(ctx); err != nil || len(v) != 0 {
		t.Errorf("moves %+v %v", v, err)
	}
	if v, err := c.GPUShare(ctx, lab); err != nil || len(v.Entries) != 0 {
		t.Errorf("cards %+v %v", v, err)
	}

	bob := memberOf(t, c, acme, "bob@example.test", "role_tenant_admin")
	_, err = bob.VDCs(ctx)
	refusedWith(t, err, http.StatusForbidden, "")
	_, err = bob.DeleteVDC(ctx, lab)
	refusedWith(t, err, http.StatusForbidden, "")

	pve.Answer("GET /pools/vdc-acme-lab", map[string]any{"members": []any{map[string]any{"id": "qemu/100", "vmid": 100, "type": "qemu", "node": "pve1"}}})
	_, err = c.DeleteVDC(ctx, lab)
	refusedWith(t, err, http.StatusConflict, "")
	pve.Answer("GET /pools/vdc-acme-lab", map[string]any{"members": []any{}})
	pve.Answer("DELETE /pools/vdc-acme-lab", nil)
	pve.Answer("DELETE /cluster/sdn/zones/"+lab.Zone, nil)
	if warnings, err := c.DeleteVDC(ctx, lab); err != nil || len(warnings) > 0 {
		t.Errorf("%q %v", warnings, err)
	}
	if err := c.DeletePolicy(ctx, lab.Cluster, policies[0]); err != nil {
		t.Error(err)
	}
}

func TestVDCNetworks(t *testing.T) {
	c, _, _, lab := stage(t)
	ctx := t.Context()
	refusedWith(t, c.AddVNetwork(ctx, lab, NewNetwork{Name: "Web!", Type: "vxlan"}), http.StatusBadRequest, "")
	if err := c.AddVNetwork(ctx, lab, NewNetwork{Name: "web", Description: "Public", Type: "vxlan", Firewall: true, CIDR: "10.5.0.0/24", Gateway: "10.5.0.1", Servers: []string{"9.9.9.9"}}); err != nil {
		t.Fatal(err)
	}
	tag := 105
	if err := c.AddVNetwork(ctx, lab, NewNetwork{Name: "office", Type: "vlan", Bridge: "vmbr0", Tag: &tag, Firewall: true}); err != nil {
		t.Fatal(err)
	}
	tag = 300
	refusedWith(t, c.AddVNetwork(ctx, lab, NewNetwork{Name: "far", Type: "vlan", Bridge: "vmbr0", Tag: &tag, Firewall: true}), http.StatusBadRequest, "")
	all, err := c.VNetworks(ctx, lab)
	if err != nil || len(all) != 2 {
		t.Fatalf("%+v %v", all, err)
	}
	at := slices.IndexFunc(all, func(n VNetwork) bool { return n.Name == "web" })
	web := all[at]
	if web.Subnet == nil || web.Subnet.Gateway != "10.5.0.1" || web.Tag == 0 || web.Use.Usable == 0 || all[1-at].Tag != 105 || all[1-at].Subnet != nil {
		t.Errorf("%+v", all)
	}
	if v, err := c.Addresses(ctx, lab, web); err != nil || len(v) != 0 {
		t.Errorf("addresses %+v %v", v, err)
	}
	web.Description, web.Subnet.Servers = "Shop", []string{"1.1.1.1"}
	if err := c.ChangeVNetwork(ctx, lab, web); err != nil {
		t.Error(err)
	}
	for _, n := range all {
		if err := c.DeleteVNetwork(ctx, lab, n); err != nil {
			t.Error(err)
		}
	}
}

func TestVDCBackups(t *testing.T) {
	c, pve, _, lab := stage(t)
	ctx := t.Context()
	vault := servertest.NewBackup(t)
	if _, err := Send[any](ctx, c, http.MethodPost, "/api/v1/connections", vault.Connection()); err != nil {
		t.Fatal(err)
	}
	servers, err := c.Places(ctx, "pbs")
	if err != nil || len(servers) != 1 || servers[0].Name != "vault" {
		t.Fatalf("%+v %v", servers, err)
	}
	if v, err := c.Datastores(ctx, servers[0].ID); err != nil || !slices.Equal(v, []string{"main"}) {
		t.Errorf("datastores %q %v", v, err)
	}
	pve.Answer("GET /storage/pbs-acme-lab", harness.PVERefusal{Status: 500, Message: "storage 'pbs-acme-lab' does not exist"})
	pve.Answer("POST /storage", harness.PVERefusal{Status: 500, Message: "disk is full"})
	problem, err := c.Bind(ctx, lab, servers[0].ID, "main", "")
	if err != nil || !strings.Contains(problem, "disk is full") {
		t.Fatalf("%q %v", problem, err)
	}
	all, err := c.Bindings(ctx, lab)
	if err != nil || len(all) != 1 || all[0].Namespace != "tenant-acme/vdc-lab" || all[0].Datastore != "main" || all[0].ServerName != "vault" || len(all[0].Storages) != 0 {
		t.Fatalf("%+v %v", all, err)
	}
	pve.Answer("POST /storage", nil)
	if err := c.Rebind(ctx, lab, all[0]); err != nil {
		t.Error(err)
	}
	if all, err := c.Bindings(ctx, lab); err != nil || len(all[0].Storages) != 1 || all[0].Storages[0].Name != "pbs-acme-lab" {
		t.Errorf("%+v %v", all, err)
	}
	pve.Answer("DELETE /storage/pbs-acme-lab", nil)
	vault.Calls()
	if warnings, err := c.Unbind(ctx, lab, all[0]); err != nil || len(warnings) > 0 {
		t.Errorf("%q %v", warnings, err)
	}
	if calls := strings.Join(vault.Calls(), "\n"); !strings.Contains(calls, "DELETE /access/users/root@pam/token/vdc-") || strings.Contains(calls, "namespace") {
		t.Errorf("the Backup Server got %s", calls)
	}
}

func TestSharedZones(t *testing.T) {
	c, pve, cluster := signedIn(t)
	ctx := t.Context()
	pve.Room()
	pve.Answer("POST /cluster/sdn/controllers", nil)
	pve.Answer("GET /cluster/sdn/controllers", []any{map[string]any{"controller": "ec1", "type": "evpn", "asn": 65000, "peers": "10.0.0.1,10.0.0.2"}})
	found, err := c.FindEVPN(ctx, cluster)
	if err != nil || !found.Reachable || len(found.Controllers) != 1 || found.Controllers[0].Name != "ec1" {
		t.Fatalf("%+v %v", found, err)
	}
	z := SharedZone{Name: "Everywhere", Zone: "evz", VRF: 7000, First: 7001, Last: 7999}
	refusedWith(t, func() error {
		_, err := c.AddShared(ctx, SharedZone{Name: "Bad", Zone: "evz", VRF: 7000}, Joining{Cluster: cluster, Controller: "ec1"})
		return err
	}(), http.StatusBadRequest, "")
	waiting, err := c.AddShared(ctx, z, Joining{Cluster: cluster, Controller: "ec1"})
	if err != nil || len(waiting) > 0 {
		t.Fatalf("%q %v", waiting, err)
	}
	all, err := c.Shared(ctx)
	if err != nil || len(all) != 1 || all[0].Zone != "evz" || len(all[0].Members) != 1 || all[0].Members[0].Controller != "ec1" {
		t.Fatalf("%+v %v", all, err)
	}
	one, err := c.SharedZone(ctx, all[0])
	if err != nil || len(one.Status) != 1 || one.Status[0].State != "missing" {
		t.Errorf("%+v %v", one, err)
	}
	all[0].Last = 8999
	if err := c.ChangeShared(ctx, all[0]); err != nil {
		t.Error(err)
	}
	if v, unread, err := c.Collisions(ctx); err != nil || len(v) != 0 || len(unread) != 0 {
		t.Errorf("%+v %q %v", v, unread, err)
	}
	pve.Answer("DELETE /cluster/sdn/zones/evz", nil)
	if _, err := c.DeleteShared(ctx, all[0]); err != nil {
		t.Error(err)
	}
}

// While somebody else changes the network of a cluster, a change of a virtual
// datacenter says what waits there, or that the cluster does not use it yet.
func TestPausedNetworks(t *testing.T) {
	c, _, _ := signedIn(t)
	ctx, pve := t.Context(), lab.New(t, "pve1", nil)
	pve.Shared()
	made, err := Send[data[struct{ ID string }]](ctx, c, http.MethodPost, "/api/v1/connections", pve.Connection("real"))
	if err != nil {
		t.Fatal(err)
	}
	cluster := made.Data.ID
	if err := c.SaveTenant(ctx, Tenant{Name: "Acme", Slug: "acme", Kind: Datacenters}); err != nil {
		t.Fatal(err)
	}
	room := VDC{Tenant: theTenant(ctx, t, c, "acme").ID, Cluster: cluster, Name: "Lab", Slug: "lab", Nodes: []string{"pve1"}, Storage: "disks", Edge: "tenant", Processors: Processors{Mode: "unrestricted", Advanced: true}}
	if err := c.SaveVDC(ctx, room); err != nil {
		t.Fatal(err)
	}
	room = only(ctx, t, c)

	pve.Stage("zones", "late", map[string]any{"type": "simple"})
	pve.Changes()
	err = c.AddVNetwork(ctx, room, NewNetwork{Name: "web", Type: "vxlan"})
	v := BlockedBy(err)
	if v == nil || v.Cluster != cluster || v.Made() || v.Digest == "" || len(v.Changes) != 1 || v.Changes[0].Title() != "The zone “late” will be made" {
		t.Errorf("a paused cluster: %+v %v", v, err)
	}
	if sent := pve.Changes(); len(sent) != 0 {
		t.Errorf("sent %q", sent)
	}
	if _, err := c.DeleteVDC(ctx, room); BlockedBy(err) == nil {
		t.Errorf("the datacenter does not say why it stays: %v", err)
	}

	// Somebody else begins between the change and its apply.
	pve.Stage("zones", "late", nil)
	pve.Settle()
	pve.Changed = func(call string) {
		if strings.HasPrefix(call, "POST /cluster/sdn/vnets") {
			pve.Stage("zones", "later", map[string]any{"type": "simple"})
		}
	}
	if err := c.AddVNetwork(ctx, room, NewNetwork{Name: "web", Type: "vxlan"}); !errors.Is(err, ErrNotApplied) || BlockedBy(err) != nil {
		t.Errorf("a change that waits: %v", err)
	}
	pve.Changed = nil
	all, err := c.VNetworks(ctx, room)
	if err != nil || len(all) != 1 {
		t.Fatalf("the networks are %+v %v", all, err)
	}
	pve.Settle()
	if err := c.DeleteVNetwork(ctx, room, all[0]); err != nil {
		t.Errorf("once nothing foreign waits: %v", err)
	}

	pve.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if strings.HasSuffix(path, "/cluster/sdn/controllers") {
			return &lab.Trouble{Status: 500, Message: "the storage of the cluster is full"}
		}
		return nil
	}
	err = c.AddVNetwork(ctx, room, NewNetwork{Name: "web", Type: "vxlan"})
	if v := BlockedBy(err); v == nil || v.Made() || v.Digest != "" || !strings.Contains(v.Reason, "the storage of the cluster is full") {
		t.Errorf("a cluster that does not say: %+v %v", v, err)
	}
	pve.Trouble = nil
	if BlockedBy(nil) != nil || BlockedBy(errors.New("no")) != nil || BlockedBy(&Error{Code: "NETWORK_PAUSED", Body: []byte(`{"error":"Ask your provider."}`)}) != nil {
		t.Error("another error is taken for a paused cluster, or one without a list")
	}
}

func TestPublicAddressKeepsMachine(t *testing.T) {
	b := Blocker{Code: "PUBLIC_ADDRESS", Context: map[string]any{"address": "203.0.113.10"}}
	if text := b.String(); !strings.Contains(text, "public address") || strings.Contains(text, "PUBLIC_ADDRESS") {
		t.Errorf("it says %q", text)
	}
}

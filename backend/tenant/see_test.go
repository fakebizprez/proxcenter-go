package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// cluster stands in for Proxmox.
type cluster struct {
	guests map[string][]Guest
	down   string // a connection that does not answer
	err    error
	shared bool
	kind   string
	calls  int
}

func (c *cluster) Guests(_ context.Context, connection string) ([]Guest, error) {
	if c.err != nil || connection == c.down {
		return nil, errors.New("down")
	}
	return c.guests[connection], nil
}

func (c *cluster) StorageShared(context.Context, string, string) (bool, string, error) {
	c.calls++
	return c.shared, c.kind, c.err
}

func iaas() Infra {
	return Infra{Kind: IaaS, VDC: newScope([]vdcRow{{
		connection: "c1", pool: "pool-1", primary: "local-zfs", nodes: []string{"pve3", "pve4"},
		libraries: []string{"iso-ro", "iso-rw"}, uploads: []string{"iso-rw"},
	}})}
}

var listing = map[string][]Guest{"c1": {
	{100, "qemu", "pve3", "pool-1"}, {101, "lxc", "pve4", "pool-1"}, {102, "qemu", "pve9", "pool-1"},
	{200, "qemu", "pve3", "other"}, {201, "qemu", "pve3", ""},
}}

func TestCheckGuests(t *testing.T) {
	const outside, missing = "Guest outside your vDC scope", "Guest not found"
	base := GuestCheck{Connection: "c1", Type: "qemu", Node: "pve3", VMIDs: []string{"100"}}
	with := func(change func(*GuestCheck)) GuestCheck { q := base; change(&q); return q }
	anywhere := func(vmids ...string) GuestCheck {
		return GuestCheck{Connection: "c1", AnyType: true, AnyNode: true, VMIDs: vmids}
	}
	for _, tt := range []struct {
		name    string
		q       GuestCheck
		status  int
		message string
	}{
		{"own guest", base, 0, ""},
		{"guest of another tenant", with(func(q *GuestCheck) { q.VMIDs = []string{"200"} }), 404, missing},
		{"no such guest", with(func(q *GuestCheck) { q.VMIDs = []string{"999"} }), 404, missing},
		{"guest without a pool", with(func(q *GuestCheck) { q.VMIDs = []string{"201"} }), 404, missing},
		{"wrong type", with(func(q *GuestCheck) { q.VMIDs = []string{"101"} }), 404, missing},
		{"any type and node", anywhere("100", "101"), 0, ""},
		{"one of a list is foreign", anywhere("100", "200", "101"), 404, missing},
		{"on a node outside the vDC", anywhere("102"), 403, outside},
		{"moved", with(func(q *GuestCheck) { q.Node = "pve4" }), 403, outside},
		{"moved and accepted", with(func(q *GuestCheck) { q.Node, q.AllowMoved = "pve4", true }), 0, ""},
		{"node outside the vDC", with(func(q *GuestCheck) { q.Node, q.AllowMoved = "pve9", true }), 403, outside},
		{"cluster outside the vDC", with(func(q *GuestCheck) { q.Connection = "c9" }), 403, outside},
		{"empty list", anywhere(), 403, outside},
		{"type and node left out", GuestCheck{Connection: "c1", VMIDs: []string{"100"}}, 403, outside},
	} {
		t.Run(tt.name, func(t *testing.T) {
			refused(t, iaas().CheckGuests(ctx, &cluster{guests: listing}, tt.q), tt.status, tt.message)
		})
	}
	down := &cluster{err: errors.New("down")}
	refused(t, iaas().CheckGuests(ctx, down, base), 503, "Unable to verify guest vDC scope")
	for _, i := range []Infra{{Kind: Provider}, {Kind: MSP}} {
		refused(t, i.CheckGuests(ctx, down, with(func(q *GuestCheck) { q.VMIDs = []string{"200"} })), 0, "")
	}
	refused(t, Infra{}.CheckGuests(ctx, &cluster{guests: listing}, base), 403, outside)

	// Bad names are refused before anything is looked up: there is no database.
	s := New(nil)
	for want, change := range map[string]func(*GuestCheck){
		"Invalid vmid":      func(q *GuestCheck) { q.VMIDs = []string{"100/config"} },
		"Invalid type":      func(q *GuestCheck) { q.Type = "vm" },
		"Invalid node name": func(q *GuestCheck) { q.Node = "pve3/../pve9" },
	} {
		refused(t, s.CheckGuests(ctx, down, "acme", with(change)), 400, want)
	}
	refused(t, s.CheckGuests(ctx, down, "default", with(func(q *GuestCheck) { q.Node = "pve3.lab.internal" })), 0, "")
}

func TestVisibleGuests(t *testing.T) {
	pve := &cluster{guests: listing}
	v, err := iaas().VisibleGuests(ctx, pve, "c1")
	if err != nil || v.All() {
		t.Fatal(v, err)
	}
	for guest, want := range map[[2]string]bool{
		{"qemu", "100"}: true, {"lxc", "101"}: true, {"", "101"}: true, {"lxc", "100"}: false,
		{"qemu", "102"}: false, {"qemu", "200"}: false, {"", "200"}: false, {"qemu", "201"}: false,
	} {
		if v.Has(guest[0], guest[1]) != want {
			t.Errorf("%v: want %v", guest, want)
		}
	}
	down := &cluster{err: errors.New("down")}
	v, err = iaas().VisibleGuests(ctx, down, "c1")
	refused(t, err, 503, "Unable to verify guest vDC scope")
	if v.Has("qemu", "100") {
		t.Error("a failed lookup shows a guest")
	}
	if v, err = iaas().VisibleGuests(ctx, down, "c9"); err != nil || v.Has("qemu", "100") {
		t.Error("another cluster", err)
	}
	if v, err = (Infra{Kind: Provider}).VisibleGuests(ctx, down, "c1"); err != nil || !v.All() || !v.Has("qemu", "200") {
		t.Error("provider", err)
	}
	if v, _ = (Infra{}).VisibleGuests(ctx, pve, "c1"); v.All() || v.Has("qemu", "100") {
		t.Error("the zero value shows a guest")
	}
}

func TestGuestNames(t *testing.T) {
	if g, err := ParseGuestKey("conn-1:qemu:pve1.internal:100"); err != nil || g != (GuestRef{"conn-1", "qemu", "pve1.internal", "100"}) {
		t.Error(g, err)
	}
	for key, want := range map[string]string{
		"bad": "Invalid vmKey format. Expected connId:type:node:vmid", "": "Invalid vmKey format", "c:qemu:pve1:100:x": "Invalid vmKey format",
		"c:vm:pve1:100": "Invalid vmKey: type", "c:qemu:pve 1:100": "Invalid vmKey: node name",
		"c:qemu:pve1:100;rm": "Invalid vmKey: vmid", ":qemu:pve1:100": "Invalid vmKey: connection id",
	} {
		_, err := ParseGuestKey(key)
		refused(t, err, 400, want)
	}
	refused(t, CheckGuestPath("lxc", "pve1", "100"), 0, "")
	refused(t, CheckGuestPath("qemu", "pve1", "1e3"), 400, "Invalid vmid")
	refused(t, CheckGuestPath("QEMU", "pve1", "100"), 400, "Invalid type")
	refused(t, CheckGuestPath("qemu", "-pve1", "100"), 400, "Invalid node name")
	refused(t, CheckGuestPath("qemu", "pve1", "100\n"), 400, "Invalid vmid")

	if kind, id, ok := HAGuest("vm:100"); kind != "qemu" || id != "100" || !ok {
		t.Error(kind, id, ok)
	}
	if kind, id, ok := HAGuest("ct:101"); kind != "lxc" || id != "101" || !ok {
		t.Error(kind, id, ok)
	}
	for _, bad := range []string{"vm:", "vm:1a", "lxc:100", "vm:100/x", ""} {
		if _, _, ok := HAGuest(bad); ok {
			t.Error(bad)
		}
	}
	if id, ok := ReplicationGuest("4711-12"); id != "4711" || !ok {
		t.Error(id, ok)
	}
	for _, bad := range []string{"100", "100-", "job:1", "1-pve2", "a-1", ""} {
		if _, ok := ReplicationGuest(bad); ok {
			t.Error(bad)
		}
	}
}

func TestInfraRules(t *testing.T) {
	msp := Infra{Kind: MSP, Owned: NewSet("m1", "m2")}
	const migration = "Migration is restricted to the provider or the MSP tenant that owns this connection"
	refused(t, Infra{Kind: Provider}.CheckMigration("x"), 0, "")
	refused(t, msp.CheckMigration("m1", "m2"), 0, "")
	refused(t, msp.CheckMigration("m1", "c1"), 403, migration)
	refused(t, iaas().CheckMigration("c1"), 403, migration)
	refused(t, Infra{}.CheckMigration("c1"), 403, migration)

	for _, tt := range []struct {
		i      Infra
		all    bool
		status int
	}{{Infra{Kind: Provider}, true, 0}, {msp, true, 0}, {iaas(), false, 403}, {Infra{}, false, 403}, {Infra{Kind: MSP}, false, 403}, {Infra{Kind: IaaS}, false, 403}} {
		_, all, err := tt.i.CheckBackupServer("m1")
		refused(t, err, tt.status, "PBS not accessible for this tenant")
		if all != tt.all {
			t.Errorf("%s: all = %v", tt.i.Kind, all)
		}
	}
	if ids, all := (Infra{}).Connections(); all || len(ids) != 0 {
		t.Error("the zero value shows connections")
	}
	if r := ReadOnlyLibrary("iso"); r.Status != 403 || r.Message != `Storage "iso" is a read-only ISO library` {
		t.Error(r)
	}
}

func TestStorageWrite(t *testing.T) {
	s, db := seed(t)
	must(t, db, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES
		('prod', 'acme-prod', 'Prod', 'iaas', now(), now()), ('other', 'other', 'Other', 'iaas', now(), now())`)
	const readOnly, elsewhere = "This storage is a read-only ISO library", "Storage not accessible"
	named := func(name string) Upload { return Upload{Filename: name} }
	for _, tt := range []struct {
		name       string
		i          Infra
		tenant     string
		on, target string
		up         Upload
		pve        cluster
		status     int
		message    string
	}{
		{"provider", Infra{Kind: Provider}, "default", "c1", "any", Upload{}, cluster{shared: true}, 0, ""},
		{"msp, its own", Infra{Kind: MSP, Owned: NewSet("c1")}, "msp", "c1", "ceph", Upload{}, cluster{shared: true}, 0, ""},
		{"msp, another", Infra{Kind: MSP, Owned: NewSet("c2")}, "msp", "c1", "ceph", Upload{}, cluster{}, 403, elsewhere},
		{"zero scope", Infra{}, "acme", "c1", "local-zfs", Upload{}, cluster{}, 403, elsewhere},
		{"own storage", iaas(), "acme", "c1", "local-zfs", Upload{}, cluster{kind: "zfspool"}, 0, ""},
		{"shared by flag", iaas(), "acme", "c1", "local-zfs", Upload{}, cluster{shared: true}, 403, "Shared storages are not writable from a tenant"},
		{"shared by type", iaas(), "acme", "c1", "local-zfs", Upload{}, cluster{kind: "zfs"}, 403, "Shared storages are not writable from a tenant"},
		{"lookup failed", iaas(), "acme", "c1", "local-zfs", Upload{}, cluster{err: errors.New("down")}, 403, elsewhere},
		{"storage outside the vDC", iaas(), "acme", "c1", "nfs", Upload{}, cluster{}, 403, elsewhere},
		{"cluster outside the vDC", iaas(), "acme", "c9", "local-zfs", Upload{}, cluster{}, 403, elsewhere},
		{"read-only library", iaas(), "acme", "c1", "iso-ro", named("custom-acme-x.iso"), cluster{}, 403, readOnly},
		{"own file", iaas(), "acme", "c1", "iso-rw", named("iso/custom-acme-x.iso"), cluster{shared: true}, 0, ""},
		{"own file, ISO", iaas(), "acme", "c1", "iso-rw", Upload{"custom-acme-x.iso", ptr("iso")}, cluster{}, 0, ""},
		{"no name", iaas(), "acme", "c1", "iso-rw", Upload{}, cluster{}, 403, readOnly},
		{"a template", iaas(), "acme", "c1", "iso-rw", Upload{"custom-acme-t.tar.gz", ptr("vztmpl")}, cluster{}, 403, "Only ISO images can be written to an ISO library"},
		{"no prefix", iaas(), "acme", "c1", "iso-rw", named("debian.iso"), cluster{}, 403,
			"files on this ISO library must be named custom-acme-<name> to be yours; the provider catalogue and other tenants' files cannot be changed"},
		{"unknown prefix", iaas(), "acme", "c1", "iso-rw", named("custom-nobody-x.iso"), cluster{}, 403, "must be named custom-acme-<name>"},
		{"another tenant's", iaas(), "acme", "c1", "iso-rw", named("custom-other-x.iso"), cluster{}, 403,
			`"custom-other-x.iso" falls in another tenant's namespace (custom-other-), rename it; the provider`},
		{"a longer slug", iaas(), "acme", "c1", "iso-rw", named("custom-acme-prod-x.iso"), cluster{}, 403, "(custom-acme-prod-)"},
		{"the longer slug's own", iaas(), "prod", "c1", "iso-rw", named("custom-acme-prod-x.iso"), cluster{}, 0, ""},
		{"no slug and no usable id", iaas(), "__", "c1", "iso-rw", named("debian.iso"), cluster{}, 403, "the provider catalogue"},
		{"no slug", iaas(), "T-Test_1", "c1", "iso-rw", named("custom-t-test1-x.iso"), cluster{}, 0, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			refused(t, s.CheckStorageWrite(ctx, &tt.pve, tt.i, tt.tenant, tt.on, tt.target, tt.up), tt.status, tt.message)
			if tt.target != "local-zfs" && tt.pve.calls > 0 {
				t.Error("asked Proxmox without need")
			}
		})
	}

	for _, tt := range []struct {
		i                 Infra
		storage, in, want string
	}{
		{Infra{Kind: Provider}, "iso-rw", "debian.iso", "debian.iso"},
		{Infra{Kind: MSP, Owned: NewSet("c1")}, "iso-rw", "debian.iso", "debian.iso"},
		{iaas(), "local-zfs", "debian.iso", "debian.iso"},
		{iaas(), "iso-ro", "debian.iso", "debian.iso"},
		{iaas(), "iso-rw", "iso/custom-acme-x.iso", "custom-acme-x.iso"},
		{iaas(), "iso-rw", "debian.iso", "custom-acme-debian.iso"},
		{iaas(), "iso-rw", "custom-other-x.iso", "custom-acme-custom-other-x.iso"},
		{iaas(), "iso-rw", "custom-nobody-x.iso", "custom-acme-custom-nobody-x.iso"},
	} {
		if got, err := s.UploadName(ctx, tt.i, "acme", "c1", tt.storage, tt.in); got != tt.want || err != nil {
			t.Errorf("%s on %s: %q %v, want %q", tt.in, tt.storage, got, err, tt.want)
		}
	}
	for name, want := range map[string]string{"lib:iso/debian.iso": " false", "custom-acme-x": "acme true", "isolib:iso/custom-acme-prod-x": "acme-prod true", "custom-acme": " true"} {
		owner, uploaded := FileOwner(name, []string{"acme-prod", "acme", "other"})
		if got := owner + map[bool]string{true: " true", false: " false"}[uploaded]; got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func parse(t *testing.T, text string) Row {
	t.Helper()
	var out Row
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func same(t *testing.T, got any, want string) {
	t.Helper()
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var a, z any
	if json.Unmarshal(b, &a) != nil || json.Unmarshal([]byte(want), &z) != nil {
		t.Fatalf("bad JSON: %s or %s", b, want)
	}
	if !reflect.DeepEqual(a, z) {
		t.Errorf("got  %s\nwant %s", b, want)
	}
}

func TestMaskCluster(t *testing.T) {
	inventory := parse(t, `{"id":"c1","name":"PVE","baseUrl":"https://x","hosts":[],"sshEnabled":true,"locationLabel":"Lyon",
		"pools":[{"poolid":"pool-1"},{"poolid":"other"},{"poolid":3}],
		"nodes":[{"node":"pve3","status":"online","ip":"10.0.0.2","cpu":0.2,"guests":[{"vmid":100,"pool":"pool-1"},{"vmid":200,"pool":"other"},{"vmid":201},{"vmid":202,"pool":""}]},
			{"node":"pve9","guests":[{"vmid":102,"pool":"pool-1"}]},{"node":"pve4"}]}`)
	before, _ := json.Marshal(inventory)
	same(t, iaas().MaskCluster(inventory), `{"id":"c1","name":"PVE","locationLabel":"Lyon","pools":[{"poolid":"pool-1"}],
		"nodes":[{"node":"pve3","status":"online","guests":[{"vmid":100,"pool":"pool-1"}]},{"node":"pve4","guests":[]}]}`)
	nothing := `{"id":"c1","name":"PVE","locationLabel":"Lyon","pools":[],"nodes":[]}`
	same(t, Infra{}.MaskCluster(inventory), nothing)
	same(t, Infra{Kind: IaaS, VDC: newScope(nil)}.MaskCluster(inventory), nothing)
	same(t, iaas().MaskCluster(Row{"id": "c9", "nodes": []any{Row{"node": "pve3"}}}), `{"id":"c9","nodes":[]}`)
	for _, i := range []Infra{{Kind: Provider}, {Kind: MSP}} {
		same(t, i.MaskCluster(inventory), string(before))
	}
	same(t, inventory, string(before)) // not changed
}

func TestViews(t *testing.T) {
	same(t, ViewConnection(parse(t, `{"id":"c1","name":"P","type":"pve","subType":null,"tenantId":"default","baseUrl":"https://x","hasCeph":true,"sshUser":"root","country":"FR","createdAt":"t0","updatedAt":"t1"}`)),
		`{"id":"c1","name":"P","type":"pve","subType":null,"createdAt":"t0","updatedAt":"t1","hasCeph":false}`)
	same(t, ViewNode(parse(t, `{"node":"pve2","id":"node/pve2","type":"node","status":"online","hastate":"maintenance","cpu":0.1,"ip":"10.0.0.2","sshPort":22}`)),
		`{"node":"pve2","id":"node/pve2","type":"node","status":"online","hastate":"maintenance"}`)
	same(t, ViewNodeStatus(parse(t, `{"cpuinfo":{"cpus":8,"cores":4,"sockets":2,"model":"Xeon"},"pveversion":"9.2"}`)), `{"cpuinfo":{"cpus":8,"cores":4,"sockets":2}}`)
	same(t, ViewNodeStatus(nil), `{"cpuinfo":{}}`)
	same(t, ViewClusterOptions(parse(t, `{"tag-style":"shape=circle","keyboard":"fr"}`)), `{"tag-style":"shape=circle"}`)
	same(t, ViewClusterOptions(nil), `{}`)
	same(t, ViewStorage(parse(t, `{"storage":"pbs1","type":"pbs","used":1,"total":2,"usedPct":44,"path":"/mnt","server":"10.0.0.9"}`)),
		`{"storage":"pbs1","type":"pbs","path":null,"server":null,"export":null,"monhost":null,"fingerprint":null}`)
	same(t, ViewSDNZone(parse(t, `{"zone":"z1","type":"vxlan","state":"new","mtu":1450,"peers":"10.0.0.1","pending":{"peers":"x"},"digest":"d"}`)),
		`{"zone":"z1","type":"vxlan","state":"new","mtu":1450,"digest":"d"}`)
	same(t, ViewFirewallNames([]any{Row{"group": "web", "comment": "x"}, Row{"name": "n"}, nil, 3}, "group"), `[{"group":"web"}]`)
	same(t, ViewFirewallNames("nope", "name"), `[]`)

	c := &Cluster{Nodes: NewSet("pve2", "pve3"), Pools: NewSet("vdc-acme")}
	pools := []Row{{"poolid": "vdc-acme", "comment": "a"}, {"poolid": "vdc-globex"}, {"poolid": 3}, {}}
	same(t, c.ViewPools(pools), `[{"poolid":"vdc-acme","comment":"a"}]`)
	same(t, (&Cluster{Pools: NewSet("")}).ViewPools([]Row{{}}), `[]`)
	mappings := rows(parse(t, `{"m":[
		{"id":"gpu","description":"A5000","map":["node=pve2,path=0000:01:00.0","node=pve1,path=0000:02:00.0","node=pve2,path=0000:03:00.0"],"checks":[1]},
		{"id":"other","map":["node=pve1"]},{"id":"nomap"},{"id":"usb","map":["id=1234:5678,node=pve3",7]}]}`)["m"])
	same(t, c.ViewMappings(mappings), `[{"id":"gpu","description":"A5000","checks":[1],"map":["node=pve2"]},{"id":"usb","map":["node=pve3"]}]`)
}

// scopeOf builds a role scope from "type target" pairs, all with vm.view.
func scopeOf(grants ...string) RoleScope {
	var g authz.Grants
	for _, s := range grants {
		kind, target, _ := strings.Cut(s, " ")
		g.Add(authz.Scope{Type: kind, Target: target}, "vm.view")
	}
	return ScopeOf(g, "vm.view")
}

func TestRoleScope(t *testing.T) {
	var g authz.Grants
	g.Add(authz.Scope{Type: "node", Target: "c1:n1"}, "node.view")
	g.Add(authz.Scope{Type: "vm", Target: "c2:n2:qemu:200"}, "vm.view")
	g.Add(authz.Scope{Type: "connection", Target: "c3"}, "backup.view")
	g.Add(authz.Scope{Type: "global"}, "events.view")
	if s := ScopeOf(g, "vm.view", "node.view"); !s.ShowsConnection("c1") || !s.ShowsConnection("c2") || s.ShowsConnection("c3") || s.All() {
		t.Error("a scope must follow the named permissions")
	}
	if !ScopeOf(g, "vm.view", "events.view").All() || !ScopeOf(authz.SuperAdmin(), "vm.view").All() {
		t.Error("global grants show everything")
	}
	if s := ScopeOf(g); s.All() || s.ShowsConnection("c1") {
		t.Error("no permission named, yet something shows")
	}

	mixed := scopeOf("node c1:n1", "vm c1:n2:qemu:200", "storage c1:pbs", "storage c4:local")
	flat := scopeOf("tag prod", "pool p")
	for name, ok := range map[string]bool{
		"granted node":                mixed.ShowsNode("c1", "n1"),
		"host of a granted VM":        mixed.ShowsNode("c1", "n2"),
		"other node":                  !mixed.ShowsNode("c1", "n3"),
		"node of a whole connection":  ConnectionScope("c1").ShowsNode("c1", "n3"),
		"a prefix is no match":        !ConnectionScope("c1").ShowsConnection("c10"),
		"infra grant":                 mixed.HasInfraGrant("c1") && !mixed.HasInfraGrant("c2"),
		"a VM is no infra grant":      !scopeOf("vm c1:n1:qemu:100").HasInfraGrant("c1"),
		"a tag is no infra grant":     !flat.HasInfraGrant("c1"),
		"a storage shows no cluster":  !mixed.ShowsConnection("c4") && mixed.HasStorageGrant("c4") && !mixed.HasStorageGrant("c9"),
		"tags need the guests":        flat.ByGuest() && flat.MayShowGuests("c9") && !flat.ShowsConnection("c9"),
		"an empty tag is nothing":     !scopeOf("tag ").ByGuest(),
		"damaged targets are nothing": !scopeOf("node :n1", "node c1", "node c1:", "connection ", "storage c1:", "storage :x", "vm c1").MayShowGuests("c1"),
		"the zero value is nothing":   !RoleScope{}.MayShowGuests("c1") && !RoleScope{}.ShowsRecord(Record{Connection: "c1", ClusterWide: true}),
	} {
		if !ok {
			t.Error(name)
		}
	}
	nodes, all := scopeOf("node c1:n1", "tag prod").Nodes("c1", NewSet("n3"))
	if all || !reflect.DeepEqual(nodes.Sorted(), []string{"n1", "n3"}) {
		t.Error(nodes, all)
	}
	if nodes, _ = mixed.Nodes("c1", NewSet("n3")); !reflect.DeepEqual(nodes.Sorted(), []string{"n1", "n2"}) {
		t.Error("hosting nodes count only for tags and pools", nodes)
	}
	if _, all = AllScope().Nodes("c1", nil); !all {
		t.Error("everything")
	}
}

func TestShowsRecord(t *testing.T) {
	vm, whole := scopeOf("vm c1:n1:qemu:100"), ConnectionScope("c1")
	mixed, tag := scopeOf("node c1:n1", "vm c1:n2:qemu:200"), scopeOf("tag prod")
	for _, tt := range []struct {
		s    RoleScope
		r    Record
		want bool
	}{
		{AllScope(), Record{}, true}, {whole, Record{Node: "n1"}, false}, {tag, Record{Node: "n1"}, false},
		{whole, Record{Connection: "c1", Node: "n7"}, true}, {whole, Record{Connection: "c1"}, true}, {whole, Record{Connection: "c2"}, false},
		{vm, Record{Connection: "c1", Node: "n1", VMID: "100"}, true}, {vm, Record{Connection: "c1", Node: "n3", VMID: "100"}, true},
		{vm, Record{Connection: "c1", Node: "n1", VMID: "101"}, false}, {vm, Record{Connection: "c1", Node: "n1"}, false},
		{vm, Record{Connection: "c1", ClusterWide: true}, false},
		{mixed, Record{Connection: "c1", Node: "n1", VMID: "999"}, true}, {mixed, Record{Connection: "c1", Node: "n2", VMID: "200"}, true},
		{mixed, Record{Connection: "c1", Node: "n2", VMID: "201"}, false}, {mixed, Record{Connection: "c1", Node: "n2"}, false},
		{mixed, Record{Connection: "c1", ClusterWide: true}, true}, {mixed, Record{Connection: "c1"}, false},
		{mixed, Record{Connection: "c2", ClusterWide: true}, false}, {tag, Record{Connection: "c9", Node: "n2"}, true},
	} {
		if got := tt.s.ShowsRecord(tt.r); got != tt.want {
			t.Errorf("%+v: %v", tt.r, got)
		}
	}
}

func TestRoleStorages(t *testing.T) {
	s := scopeOf("node cA:n1", "storage cA:pbs-main", "storage cB:local")
	for _, tt := range []struct {
		s    RoleScope
		on   string
		st   Storage
		want bool
	}{
		{s, "cA", Storage{Name: "local", Node: "n1"}, true}, {s, "cA", Storage{Name: "local", Node: "n2"}, false},
		{s, "cA", Storage{Name: "ceph", Shared: true, Mounts: []string{"n1", "n2"}}, true}, {s, "cA", Storage{Name: "nfs", Shared: true, Mounts: []string{"n2"}}, false},
		{s, "cA", Storage{Name: "ceph", Shared: true}, true}, {s, "cA", Storage{Name: "pbs-main", Shared: true, Mounts: []string{"n3"}}, true},
		{s, "cB", Storage{Name: "local", Node: "n9"}, true}, {s, "cB", Storage{Name: "ceph", Shared: true}, false}, {s, "cB", Storage{Name: "other", Node: "n9"}, false},
		{AllScope(), "cA", Storage{Name: "x"}, true}, {ConnectionScope("cA"), "cA", Storage{Name: "x", Node: "n9"}, true},
		{scopeOf("vm cA:n1:qemu:100", "pool p"), "cA", Storage{Name: "local", Node: "n1"}, false},
		{scopeOf("vm cA:n1:qemu:100", "pool p"), "cA", Storage{Name: "ceph", Shared: true}, false},
	} {
		if got := tt.s.ShowsStorage(tt.on, tt.st); got != tt.want {
			t.Errorf("%s %+v: %v", tt.on, tt.st, got)
		}
	}
	tree := `{"connId":"cA","nodes":[{"node":"n1","storages":[{"storage":"local"},{"storage":"ISO"}]},{"node":"n2","storages":[{"storage":"local"}]}],
		"sharedStorages":[{"storage":"ceph"},{"storage":"pbs-main"}]}`
	filter := func(s RoleScope, want string) {
		t.Helper()
		out, ok := s.FilterStorages(parse(t, tree))
		if ok != (want != "") {
			t.Errorf("ok = %v", ok)
		} else if ok {
			same(t, out, want)
		}
	}
	filter(AllScope(), tree)
	filter(s, `{"connId":"cA","nodes":[{"node":"n1","storages":[{"storage":"local"},{"storage":"ISO"}]}],"sharedStorages":[{"storage":"ceph"},{"storage":"pbs-main"}]}`)
	filter(scopeOf("storage cA:local"), `{"connId":"cA","nodes":[{"node":"n1","storages":[{"storage":"local"}]},{"node":"n2","storages":[{"storage":"local"}]}],"sharedStorages":[]}`)
	filter(scopeOf("node cZ:n1"), "")
}

func TestRoleFilterCluster(t *testing.T) {
	full := parse(t, `{"id":"cB","pools":[{"poolid":"owned"},{"poolid":"foreign"},{"poolid":"empty"}],"nodes":[
		{"node":"n1","guests":[{"type":"qemu","vmid":100,"pool":"owned","tags":"web; prod"}]},{"node":"n2","guests":[{"type":"lxc","vmid":"200","pool":"foreign"}]}]}`)
	names := func(c Row) string {
		var out []string
		for _, n := range rows(c["nodes"]) {
			out = append(out, text(n, "node"))
		}
		for _, p := range rows(c["pools"]) {
			out = append(out, text(p, "poolid"))
		}
		return strings.Join(out, " ")
	}
	for _, tt := range []struct{ grant, want string }{
		{"global ", "n1 n2 owned foreign empty"}, {"connection cB", "n1 n2 owned foreign empty"},
		{"node cB:n1", "n1 owned foreign empty"}, {"node cX:n1", ""},
		{"vm cB:n2:lxc:200", "n2 owned foreign empty"}, {"tag prod", "n1 owned"}, {"pool foreign", "n2 foreign"}, {"tag nope", ""},
	} {
		var g authz.Grants
		kind, target, _ := strings.Cut(tt.grant, " ")
		g.Add(authz.Scope{Type: kind, Target: target}, "vm.view")
		if got := names(ScopeOf(g, "vm.view").FilterCluster(FilterGuests(g, "vm.view", full))); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.grant, got, tt.want)
		}
	}
	bare := parse(t, `{"id":"cB","nodes":[{"node":"n1"},{"node":"n2"}]}`)
	same(t, scopeOf("node cB:n1").FilterCluster(bare), `{"id":"cB","nodes":[{"node":"n1"}]}`)
	same(t, scopeOf("node cB:n2", "tag x").FilterCluster(bare), `{"id":"cB","nodes":[{"node":"n2"}]}`)

	empty := Row{"id": "cB", "nodes": []Row{}}
	if !ConnectionScope("cB").KeepsCluster(empty) || scopeOf("tag x").KeepsCluster(empty) || !scopeOf("tag x").KeepsCluster(bare) {
		t.Error("which clusters stay")
	}
}

func TestShowsVDC(t *testing.T) {
	for _, tt := range []struct{ grant, want string }{
		{"global ", "A B"}, {"tag prod", "A B"}, {"connection conn-A", "A"}, {"pool vdc-b", "B"}, {"node conn-A:a2", "A"}, {"node conn-A:b1", ""},
		{"vm conn-B:b1:qemu:104", "B"}, {"connection conn-Z", ""}, {"connection ", ""}, {"node conn-A", ""},
		{"some-future-scope x", ""}, {"inherit ", ""}, // Node shows both for these
	} {
		kind, target, _ := strings.Cut(tt.grant, " ")
		scopes := []authz.Scope{{Type: kind, Target: target}}
		var got []string
		if ShowsVDC(scopes, "conn-A", "vdc-a", []string{"a1", "a2"}) {
			got = append(got, "A")
		}
		if ShowsVDC(scopes, "conn-B", "vdc-b", []string{"b1"}) {
			got = append(got, "B")
		}
		if strings.Join(got, " ") != tt.want {
			t.Errorf("%s: %v, want %q", tt.grant, got, tt.want)
		}
	}
	if ShowsVDC(nil, "conn-A", "vdc-a", nil) {
		t.Error("no scope shows a vDC")
	}
}

func TestGraphAccess(t *testing.T) {
	for path, want := range map[string]string{
		"/nodes/pve1/qemu/100": "vm.view vm c:pve1:qemu:100", "/nodes/pve1/lxc/200": "vm.view vm c:pve1:lxc:200",
		"/nodes/pve1": "node.view node c:pve1", "/nodes/pve1/": "node.view node c:pve1", "/nodes/pve1/storage/local": "node.view node c:pve1",
		"/nodes/pve1/qemu": "node.view node c:pve1", "/cluster/resources": "", "/nodes/": "", "/nodes": "", "": "",
	} {
		got := ""
		if permission, on, ok := GraphAccess("c", path); ok {
			got = permission + " " + string(on.Kind) + " " + on.ID
		}
		if got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

func TestVMIDs(t *testing.T) {
	for body, want := range map[string]string{
		`{}`: "unset", `{"vmidRangeStart":null,"vmidRangeEnd":null}`: "clear", `{"vmidRangeStart":200,"vmidRangeEnd":300}`: "range",
		`{"vmidRangeStart":100}`: "both be integers", `{"vmidRangeEnd":null}`: "both be integers", `{"vmidRangeStart":null,"vmidRangeEnd":200}`: "both be integers",
		`{"vmidRangeStart":"100","vmidRangeEnd":200}`: "both be integers", `{"vmidRangeStart":100.5,"vmidRangeEnd":200}`: "both be integers",
		`{"vmidRangeStart":99,"vmidRangeEnd":200}`: "within 100-999999999", `{"vmidRangeStart":100,"vmidRangeEnd":1000000000}`: "within 100-999999999",
		`{"vmidRangeStart":300,"vmidRangeEnd":200}`: "less than or equal",
	} {
		r, set, err := ParseVMIDRange(parse(t, body))
		switch want {
		case "unset", "clear":
			if r != nil || set != (want == "clear") || err != nil {
				t.Error(body, r, set, err)
			}
		case "range":
			if err != nil || !set || *r != (VMIDRange{200, 300}) {
				t.Error(body, r, set, err)
			}
		default:
			refused(t, err, 400, want)
		}
	}
	r := VMIDRange{200, 202}
	if id, ok := r.Free(map[int]bool{200: true, 202: true}); id != 201 || !ok {
		t.Error(id, ok)
	}
	if _, ok := r.Free(map[int]bool{200: true, 201: true, 202: true}); ok {
		t.Error("a full range has no free id")
	}

	s, db := seed(t)
	pve := &cluster{guests: map[string][]Guest{"c1": {{VMID: 250}}, "c3": {{VMID: 260}}, "m1": {{VMID: 270}}}}
	refused(t, s.CheckVMID(ctx, pve, "acme", 5), 0, "") // no range
	must(t, db, `UPDATE tenants SET vmid_range_start = 200, vmid_range_end = 300 WHERE id = 'acme'`)
	refused(t, s.CheckVMID(ctx, pve, "acme", 251), 0, "")
	refused(t, s.CheckVMID(ctx, pve, "acme", 270), 0, "") // only the MSP has it
	refused(t, s.CheckVMID(ctx, pve, "acme", 199), 400, "VMID must be within your tenant range 200-300")
	refused(t, s.CheckVMID(ctx, pve, "acme", 250), 409, "VMID 250 is already in use in your infrastructure")
	refused(t, s.CheckVMID(ctx, pve, "acme", 260), 409, "already in use") // on the cluster of a disabled vDC
	pve.down = "c2"
	refused(t, s.CheckVMID(ctx, pve, "acme", 251), 503, "connection(s) unreachable: beta")
	used, unreachable, err := s.UsedVMIDs(ctx, pve, "msp")
	if err != nil || unreachable != nil || !reflect.DeepEqual(used, map[int]bool{270: true}) {
		t.Error(used, unreachable, err)
	}
	if used, _, err = s.UsedVMIDs(ctx, pve, "none"); err != nil || len(used) != 0 {
		t.Error(used, err)
	}
	if id, name, err := s.VMIDConflict(ctx, VMIDRange{300, 400}, ""); id != "acme" || name != "Acme" || err != nil {
		t.Error(id, name, err)
	}
	if id, _, err := s.VMIDConflict(ctx, VMIDRange{300, 400}, "acme"); id != "" || err != nil {
		t.Error(id, err)
	}
	if id, _, err := s.VMIDConflict(ctx, VMIDRange{301, 400}, ""); id != "" || err != nil {
		t.Error(id, err)
	}

	s.Suggested("acme", 200)
	used = map[int]bool{}
	s.AddSuggested("msp", used)
	if len(used) != 0 {
		t.Error("suggested to another tenant")
	}
	if s.AddSuggested("acme", used); !used[200] {
		t.Error("the suggestion is forgotten")
	}
	s.suggested["acme"][200] = now().Add(-1)
	used = map[int]bool{}
	if s.AddSuggested("acme", used); used[200] {
		t.Error("the suggestion does not expire")
	}
}

// A role from before the check of targets may still have such a scope.
func TestMalformedConnectionScope(t *testing.T) {
	if s := scopeOf("connection c1:n1"); s.whole.Has("c1") {
		t.Error("a node counts as its whole connection")
	}
}

// The same for a node scope that names one guest.
func TestMalformedNodeScope(t *testing.T) {
	if s := scopeOf("node c1:n1:qemu:100"); s.tree["c1"].Has("n1") || s.nodes["c1"].Has("n1") {
		t.Error("a guest counts as its whole node")
	}
}

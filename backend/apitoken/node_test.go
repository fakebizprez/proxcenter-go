package apitoken

import (
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

type nodeField struct{ Source, Field string }

func (f *nodeField) field() field {
	if f == nil {
		return field{}
	}
	return field{map[string]int{"body": inBody, "query": inQuery}[f.Source], f.Field}
}

// nodeData is testdata/node.json, written by export.ts from the Node code.
type nodeData struct {
	Entries []struct {
		ID, Method, Pattern  string
		RequiredScopes       []string
		ConnectionSegment    string
		VMKeySegment         string
		ConnectionField      *nodeField
		Perimeter            string
		SegmentEnum          map[string][]string
		SegmentExclude       map[string][]string
		EncodedSlashSegment  string
		ClusterObject        bool
		SecondaryConnections []nodeField
		SecondaryPermissions []string
		GuestScope           *struct {
			Connection, Node, Type, VMID, VMKey string
			AllowMovedNode                      bool
			VMIDField                           *nodeField
		}
	}
	Scopes []struct {
		ID                 string
		Permissions, Parts []string

		Write, CreatorChecked, ReadsAdminData, Fleet, ProviderOnly bool
	}
	Matches []struct {
		Path, Allow string
		Entries     map[string]string
	}
	Hashes []struct {
		Secret, Hash string
		Prefix       *string
	}
}

func node(t *testing.T) nodeData {
	t.Helper()
	f, err := os.Open("testdata/node.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out nodeData
	d := json.NewDecoder(f)
	d.DisallowUnknownFields() // a field Go does not carry over must be noticed
	if err := d.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAllowlistIsNodes(t *testing.T) {
	want := node(t).Entries
	if len(want) != 275 || len(allowlist) != len(want) {
		t.Fatalf("Go has %d entries, Node has %d", len(allowlist), len(want))
	}
	for i, n := range want {
		e := entry{id: n.ID, method: n.Method, pattern: n.Pattern, scopes: n.RequiredScopes, connection: n.ConnectionSegment, vmKey: n.VMKeySegment,
			connectionField: n.ConnectionField.field(), only: n.SegmentEnum, except: n.SegmentExclude, slash: n.EncodedSlashSegment,
			cluster: n.ClusterObject, otherPermissions: n.SecondaryPermissions,
			perimeter: map[string]int{"handler": byHandler, "fleet": everywhere}[n.Perimeter]}
		if len(e.scopes) == 0 {
			e.scopes = nil
		}
		for _, f := range n.SecondaryConnections {
			e.otherConnections = append(e.otherConnections, f.field())
		}
		if g := n.GuestScope; g != nil {
			e.guest = &guestSource{g.Connection, g.Node, g.Type, g.VMID, g.AllowMovedNode, g.VMKey, g.VMIDField.field()}
		}
		if !reflect.DeepEqual(allowlist[i], e) {
			t.Errorf("entry %d\n Go   %+v\n Node %+v", i, allowlist[i], e)
		}
	}
}

func TestAllowlistIsSound(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range allowlist {
		if seen[e.id] {
			t.Errorf("%s is there twice", e.id)
		}
		seen[e.id] = true
		if e.writes() && len(e.scopes) == 0 {
			t.Errorf("%s writes and needs no scope", e.id)
		}
		segments := []string{e.connection, e.vmKey, e.slash}
		if g := e.guest; g != nil {
			segments = append(segments, g.connection, g.node, g.kind, g.vmid, g.key)
		}
		segments = slices.AppendSeq(slices.AppendSeq(segments, maps.Keys(e.only)), maps.Keys(e.except))
		for _, s := range segments {
			if s != "" && !strings.Contains(e.pattern, "{"+s+"}") {
				t.Errorf("%s names a segment %q that its pattern does not have", e.id, s)
			}
		}
	}
}

func TestScopesAreNodes(t *testing.T) {
	want := node(t).Scopes
	if len(scopes) != len(want) {
		t.Fatalf("Go has %d scopes, Node has %d", len(scopes), len(want))
	}
	for i, n := range want {
		s := scopes[i]
		parts := scopeIDs(func(p scope) bool { return p.whole == n.ID })
		if s.id != n.ID || !slices.Equal(strings.Fields(s.permissions), n.Permissions) || !slices.Equal(parts, n.Parts) {
			t.Errorf("scope %d: Go %+v, Node %+v", i, s, n)
		}
		got := []bool{is(s.id, write), is(s.id, write|adminData), is(s.id, adminData), is(s.id, fleet), is(s.id, providerOnly)}
		if !slices.Equal(got, []bool{n.Write, n.CreatorChecked, n.ReadsAdminData, n.Fleet, n.ProviderOnly}) {
			t.Errorf("%s: flags %v, Node %+v", s.id, got, n)
		}
	}
}

func TestMatchesLikeNode(t *testing.T) {
	for _, m := range node(t).Matches {
		if got := allowed(m.Path); got != m.Allow {
			t.Errorf("%s: Allow %q, Node %q", m.Path, got, m.Allow)
		}
		for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "get"} {
			got := ""
			if e, _ := find(m.Path, method); e != nil {
				got = e.id
			}
			if got != m.Entries[method] {
				t.Errorf("%s %s: %q, Node %q", method, m.Path, got, m.Entries[method])
			}
		}
	}
}

func TestMatch(t *testing.T) {
	if e, values := find("/api/v1/pbs/conn-42/backups", "HEAD"); e == nil || e.id != "pbs-backups" || values["id"] != "conn-42" {
		t.Errorf("got %+v %v", e, values)
	}
	// Node's URL parser resolves these before its matcher sees them.
	for _, path := range []string{"/api/v1/pbs/%2e%2E/backups", "/api/v1/pbs/.%2e/backups", "/api/v1/pbs/%2e/backups", "", "api/v1/vms"} {
		if allowed(path) != "" {
			t.Errorf("%q matched", path)
		}
	}
}

func TestHashesLikeNode(t *testing.T) {
	tokens := &Tokens{Config: Config{Pepper: pepper("unit-secret")}}
	for _, h := range node(t).Hashes {
		got, err := tokens.hash(h.Secret)
		if err != nil || got != h.Hash {
			t.Errorf("hash of %q: %s, %v", h.Secret, got, err)
		}
		want := ""
		if h.Prefix != nil {
			want = *h.Prefix
		}
		if got := prefixOf(h.Secret); got != want {
			t.Errorf("prefix of %q: %q, Node %q", h.Secret, got, want)
		}
	}
	if _, err := (&Tokens{Config: Config{Pepper: pepper("")}}).hash("pxc_x"); err == nil {
		t.Error("hashed without a pepper")
	}
	secret, hash, err := tokens.generate()
	if again, _ := tokens.hash(secret); err != nil || len(secret) != 47 || again != hash {
		t.Errorf("generated a secret of %d characters, %v", len(secret), err)
	}
}

func TestScopes(t *testing.T) {
	if got := expand([]string{"nodes:read", "vms:read", "vms:power", "nope", "__proto__"}); !slices.Equal(got,
		[]string{"connection.view", "node.view", "vm.restart", "vm.start", "vm.stop", "vm.suspend", "vm.view"}) {
		t.Errorf("got %v", got)
	}
	for _, tt := range []struct {
		carried, id string
		want        bool
	}{
		{"storage:write", "storage:upload", true}, {"storage:write", "storage:write", true},
		{"storage:upload", "storage:write", false}, {"storage:upload", "storage:delete", false}, {"", "nope", false},
	} {
		if got := Carries([]string{tt.carried}, tt.id); got != tt.want {
			t.Errorf("%q carries %q: %v", tt.carried, tt.id, got)
		}
	}
	all, some := principal.Connections{All: true}, principal.Connections{IDs: []string{"c1"}}
	if got := Offered(authz.DefaultTenant, all); len(got) != len(scopes)+len(ownScopes) {
		t.Errorf("the provider is offered %d scopes", len(got))
	}
	if got := Offered("t1", all); slices.Contains(got, "vdcs:delete") || !slices.Contains(got, "k8s:read") {
		t.Errorf("a customer is offered %v", got)
	}
	if got := Offered("t1", some); slices.Contains(got, "k8s:read") || slices.Contains(got, "users:write") || !slices.Contains(got, "vms:write") {
		t.Errorf("a limited token is offered %v", got)
	}
}

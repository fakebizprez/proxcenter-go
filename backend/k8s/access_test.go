package k8s

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// stage has the cluster c1 with the projects p1 (a, b) and p2 (c), the cluster
// c2, and c3 of another tenant.
func stage(t *testing.T) *api.Kit {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'msp', now(), now())`)
	sealed, err := k.Keys.Encrypt("tok")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"c1", "default"}, {"c2", "default"}, {"c3", "acme"}} {
		if _, err := k.DB.Exec(t.Context(), `INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at)
			VALUES ($1, $2, $1, 'https://10.0.0.1:6443', $3, 'token', now())`, c[0], c[1], sealed); err != nil {
			t.Fatal(err)
		}
	}
	apitest.Exec(t, k,
		`INSERT INTO k8s_projects (id, tenant_id, cluster_id, name, created_at, updated_at) VALUES ('p1', 'default', 'c1', 'one', now(), now()), ('p2', 'default', 'c1', 'two', now(), now()), ('p3', 'acme', 'c3', 'three', now(), now())`,
		`INSERT INTO k8s_project_namespaces (id, project_id, cluster_id, namespace) VALUES ('n1', 'p1', 'c1', 'a'), ('n2', 'p1', 'c1', 'b'), ('n3', 'p2', 'c1', 'c'), ('n4', 'p3', 'c3', 'z')`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('viewer', 'viewer', now(), now())`,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('kv', 'k8s.view', 'k8s') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'viewer', id FROM rbac_permissions WHERE name = 'k8s.view'`,
	)
	return k
}

// as makes a call by a user who can view the scopes, given as type and target.
func as(t *testing.T, k *api.Kit, user string, scopes ...string) *api.Call {
	apitest.Exec(t, k, `INSERT INTO users (id, email, created_at, updated_at) VALUES ('`+user+`', '`+user+`@example.test', now(), now())`)
	for i := 0; i < len(scopes); i += 2 {
		apitest.Exec(t, k, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at)
			VALUES ('`+user+scopes[i+1]+`', '`+user+`', 'viewer', '`+scopes[i]+`', NULLIF('`+scopes[i+1]+`', ''), 'default', now())`)
	}
	c := apitest.Call(t, k, "", "id", "c1")
	c.Caller = principal.Principal{Kind: principal.Session, Tenant: "default", UserID: user, Connections: principal.Connections{All: true}}
	return c
}

func TestWhoSeesWhat(t *testing.T) {
	k := stage(t)
	for _, tt := range []struct {
		user       string
		scopes     []string
		all        bool
		namespaces []string // nil when refused
		clusters   string   // those of the perimeter with projects
	}{
		{"everywhere", []string{"global", ""}, true, nil, "c1 c2 "},
		{"one", []string{"k8s_cluster", "c1"}, true, nil, "c1 "},
		{"two", []string{"k8s_cluster", "c2"}, false, nil, "c2 "},
		{"member", []string{"k8s_project", "p1"}, false, []string{"a", "b"}, "c1 "},
		{"both", []string{"k8s_project", "p1", "k8s_project", "p2"}, false, []string{"a", "b", "c"}, "c1 "},
		{"foreign", []string{"k8s_project", "p3"}, false, nil, ""},
		{"connection", []string{"connection", "c1"}, false, nil, "refused"},
		{"none", nil, false, nil, "refused"},
	} {
		c := as(t, k, tt.user, tt.scopes...)
		cl, s, err := OpenScoped(c, View)
		if allowed := tt.all || tt.namespaces != nil; allowed != (err == nil) {
			t.Errorf("%s: %v", tt.user, err)
			continue
		}
		if err == nil && (cl.ID != "c1" || s.All != tt.all || !tt.all && !reflect.DeepEqual(s.Namespaces(), tt.namespaces)) {
			t.Errorf("%s: %+v", tt.user, s)
		}
		if _, err := Open(c, View); (err == nil) != tt.all {
			t.Errorf("%s opens the whole cluster: %v", tt.user, err)
		}
		if _, err := Open(c, Manage); err == nil {
			t.Errorf("%s may manage", tt.user)
		}
		p, err := PerimeterOf(c, View, true)
		got := ""
		for _, id := range []string{"c1", "c2"} {
			if p.Has(id) {
				got += id + " "
			}
		}
		if err != nil {
			got = "refused"
		}
		if got != tt.clusters {
			t.Errorf("%s has the clusters %q", tt.user, got)
		}
	}
	c := apitest.Call(t, k, "", "id", "c3")
	if _, err := Open(c, View); !errors.Is(err, ErrNoCluster) {
		t.Errorf("a cluster of another tenant: %v", err)
	}
	if s := (Scope{namespaces: map[string]bool{"": true}}); s.Has("") || s.Has("x") {
		t.Error("an empty scope has something")
	}
}

func TestOneClientPerCredential(t *testing.T) {
	k := stage(t)
	c := apitest.Call(t, k, "", "id", "c1")
	get := func() (*Cluster, *Client) {
		cl, err := Open(c, View)
		if err != nil {
			t.Fatal(err)
		}
		client, err := cl.Client()
		if err != nil {
			t.Fatal(err)
		}
		return cl, client
	}
	cl, first := get()
	if _, again := get(); again != first {
		t.Error("the client is not shared")
	}
	cred := cl.Credential
	cred.Secret = "new"
	if err := cl.Replace(c, cred, &Nodes{1, 2}); err != nil {
		t.Fatal(err)
	}
	after, second := get()
	if second == first || second.token != "new" || after.Version != cl.Version+1 || string(after.Health) != `{"nodesReady": 1, "nodesTotal": 2}` {
		t.Errorf("version %d, health %s", after.Version, after.Health)
	}
	if late, err := cl.Client(); err != nil || late.token != "tok" {
		t.Errorf("a request from before the change: %v", err)
	}
	if _, still := get(); still != second {
		t.Error("the old credential took the place of the new one")
	}

	var m Memo[int]
	n := 0
	read := func() (int, error) { n++; return n, nil }
	for _, want := range []int{1, 1} {
		if v, _ := m.Get(after, time.Minute, read); v != want {
			t.Errorf("kept %d", v)
		}
	}
	if v, _ := m.Get(after, 0, read); v != 2 {
		t.Errorf("a refresh gives %d", v)
	}
	if v, _ := m.Get(cl, time.Minute, read); v != 3 {
		t.Errorf("another credential gives %d", v)
	}
}

func TestStoredClusters(t *testing.T) {
	k := stage(t)
	c := apitest.Call(t, k, "")
	conn := "x"
	id, err := Create(c, NewCluster{Name: "new", Distro: "k3s", Source: "imported", Connection: &conn, Credential: Credential{Server: "https://10.0.0.2", Kind: Token, Secret: "hush", Context: "lab"}})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := ListClusters(t.Context(), k.DB, "default")
	if err != nil || len(rows) != 3 || rows[0].ID != id || rows[0].sealed == "hush" {
		t.Fatalf("%+v, %v", rows, err)
	}
	cl, err := Load(c, id)
	if err != nil || cl.Credential.Secret != "hush" || cl.CA != nil || *cl.Connection != "x" || cl.Health != nil {
		t.Errorf("%+v, %v", cl, err)
	}
	if ok := ValidRef("a", "system:node"); !ok || ValidRef("A", "") || ValidRef("a/b", "x") || ValidRef("a", "../x") || ValidRef("", "a/b") || ValidName("..") {
		t.Error("names")
	}
}

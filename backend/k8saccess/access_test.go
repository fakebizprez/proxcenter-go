package k8saccess

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
)

// stage has a cluster "c1" and "ann", who may work in the namespaces of the
// project p1 there.
func stage(t *testing.T) (*api.Kit, *k8stest.Server) {
	k, s := apitest.New(t), k8stest.New(t)
	s.Register(t, k, "c1")
	apitest.Exec(t, k,
		`UPDATE kubernetes_clusters SET relay_enabled = true, user_access_enabled = true`,
		`INSERT INTO k8s_projects (id, tenant_id, cluster_id, name, created_at, updated_at) VALUES ('p1', 'default', 'c1', 'one', now(), now())`,
		`INSERT INTO k8s_project_namespaces (id, project_id, cluster_id, namespace) VALUES ('n1', 'p1', 'c1', 'a'), ('n2', 'p1', 'c1', 'b')`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('works', 'works', now(), now())`,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('kv', 'k8s.view', 'k8s'), ('km', 'k8s.manage', 'k8s') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'works', id FROM rbac_permissions WHERE name IN ('k8s.view', 'k8s.manage')`,
		`INSERT INTO users (id, email, totp_enabled, created_at, updated_at) VALUES ('ann', 'ann@example.test', true, now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 'default', true, now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g1', 'ann', 'works', 'k8s_project', 'p1', 'default', now())`,
	)
	s.Put(t, "/api/v1/namespaces/a", `{}`, "/api/v1/namespaces/b", `{}`)
	s.Answer("POST /api/v1/namespaces/proxcenter-users/serviceaccounts/"+accountName("ann")+"/token", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":{"token":"hers"}}`))
	})
	return k, s
}

func cluster(t *testing.T, k *api.Kit) *k8s.Cluster {
	t.Helper()
	cl, err := k8s.Find(t.Context(), k, "default", "c1")
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

func count(t *testing.T, k *api.Kit, sql string) (n int) {
	t.Helper()
	if err := k.DB.QueryRow(t.Context(), sql).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAccessFollowsTheRights(t *testing.T) {
	k, s := stage(t)
	if _, a, err := give(t.Context(), k, cluster(t, k), "ann", "ann@example.test"); err != nil || len(a.Grants.Namespaces) != 2 {
		t.Fatalf("%v, %v", a.Grants, err)
	}
	if got := s.Paths("/rolebindings/"); len(got) != 2 {
		t.Fatalf("bindings: %q", got)
	}
	s.Calls()

	// A namespace leaves the project.
	apitest.Exec(t, k, `DELETE FROM k8s_project_namespaces WHERE namespace = 'b'`)
	ProjectsChanged(t.Context(), k, "c1")
	if got := s.Paths("/rolebindings/"); len(got) != 1 || !strings.Contains(got[0], "/namespaces/a/") {
		t.Errorf("bindings after a namespace left: %q", got)
	}

	// The cluster is down when the last right goes. The regular check does it later.
	account := "/api/v1/namespaces/" + home + "/serviceaccounts/" + accountName("ann")
	s.Refuse("DELETE "+account, http.StatusInternalServerError)
	apitest.Exec(t, k, `DELETE FROM rbac_user_roles WHERE id = 'g1'`)
	ProjectsChanged(t.Context(), k, "c1")
	if s.Object(account) == "" || count(t, k, `SELECT count(*) FROM k8s_user_accesses WHERE state = 'revoke_pending'`) != 1 {
		t.Error("an access that could not be taken away is not waiting for it")
	}
	// Giving the right back does not bring it back.
	apitest.Exec(t, k, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g1', 'ann', 'works', 'k8s_project', 'p1', 'default', now())`)
	s.Refuse("DELETE "+account, 0)
	if err := checkAll(t.Context(), k); err != nil {
		t.Fatal(err)
	}
	if got := s.Paths(accountName("ann")); len(got) != 0 || count(t, k, `SELECT count(*) FROM k8s_user_accesses`) != 0 {
		t.Errorf("left after the check: %q", got)
	}
}

func TestWhoGetsNoAccess(t *testing.T) {
	k, s := stage(t)
	for _, tt := range []struct {
		name, sql string
		want      error
	}{
		{"disabled", `UPDATE users SET enabled = false WHERE id = 'ann'`, errNotEligible},
		{"without a second factor", `UPDATE users SET enabled = true, totp_enabled = false WHERE id = 'ann'`, errNotEligible},
		{"limited", `UPDATE users SET totp_enabled = true WHERE id = 'ann'; INSERT INTO k8s_user_access_limits (id, tenant_id, cluster_id, user_id, "limit", updated_at) VALUES ('l', 'default', 'c1', 'ann', 'none', now())`, errLimited},
		{"without rights", `DELETE FROM k8s_user_access_limits; DELETE FROM rbac_user_roles WHERE user_id = 'ann'`, ErrNoRights},
	} {
		apitest.Exec(t, k, strings.Split(tt.sql, "; ")...)
		if _, _, err := give(t.Context(), k, cluster(t, k), "ann", "ann@example.test"); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, err, tt.want)
		}
	}
	if got := s.Calls(); len(got) != 0 {
		t.Errorf("the cluster was called: %q", got)
	}
}

func TestCheckPutsAClusterRight(t *testing.T) {
	k, s := stage(t)
	if _, _, err := give(t.Context(), k, cluster(t, k), "ann", "ann@example.test"); err != nil {
		t.Fatal(err)
	}
	account := accountName("ann")
	const rb = "/apis/rbac.authorization.k8s.io/v1/"
	good := rb + "namespaces/a/rolebindings/" + accountBinding(account)
	s.Put(t,
		good, strings.Replace(s.Object(good), `"view"`, `"cluster-admin"`, 1), // widened
		rb+"clusterrolebindings/sneaky", `{"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"ServiceAccount","name":"`+account+`","namespace":"proxcenter-users"}]}`,
		rb+"clusterrolebindings/shared", `{"roleRef":{"kind":"ClusterRole","name":"view"},"subjects":[{"kind":"Group","name":"system:serviceaccounts:proxcenter-users"},{"kind":"User","name":"jane"}]}`,
		rb+"clusterrolebindings/other", `{"roleRef":{"kind":"ClusterRole","name":"view"},"subjects":[{"kind":"User","name":"jane"}]}`,
		rb+"namespaces/proxcenter-users/rolebindings/inside", `{"roleRef":{"kind":"ClusterRole","name":"edit"},"subjects":[{"kind":"User","name":"jane"}]}`,
		"/api/v1/namespaces/proxcenter-users/secrets/forever", `{"type":"kubernetes.io/service-account-token"}`,
		"/api/v1/namespaces/proxcenter-users/serviceaccounts/pxc-ghost", `{}`,
	)
	if ok, err := enforceCluster(t.Context(), k, "c1"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if o := s.Object(good); !strings.Contains(o, `"view"`) {
		t.Errorf("the widened binding: %s", o)
	}
	for _, path := range []string{"clusterrolebindings/sneaky", "rolebindings/inside", "secrets/forever", "serviceaccounts/pxc-ghost"} {
		if got := s.Paths(path); len(got) != 0 {
			t.Errorf("still there: %q", got)
		}
	}
	if o := s.Object(rb + "clusterrolebindings/shared"); !strings.Contains(o, "jane") || strings.Contains(o, "proxcenter-users") {
		t.Errorf("a binding shared with others: %s", o)
	}
	s.Changes()
	if ok, err := enforceCluster(t.Context(), k, "c1"); !ok || err != nil || len(s.Changes()) != 0 {
		t.Errorf("a cluster that is right was changed: %v %v", ok, err)
	}
	if n := count(t, k, `SELECT count(*) FROM audit_logs WHERE resource_type = 'kubernetesUserAccessDrift'`); n != 1 {
		t.Errorf("%d rows about it, want 1", n)
	}
	// Someone deletes the account: the user has none, and a new one is not made.
	s.Put(t, "/api/v1/namespaces/proxcenter-users/serviceaccounts/"+account, "")
	if ok, err := enforceCluster(t.Context(), k, "c1"); !ok || err != nil || count(t, k, `SELECT count(*) FROM k8s_user_accesses`) != 0 {
		t.Errorf("an account that is gone: %v %v", ok, err)
	}
}

func TestCheckLeavesTheNamespaceOfOthers(t *testing.T) {
	k, s := stage(t)
	s.Put(t,
		"/api/v1/namespaces/"+home, `{"metadata":{"labels":{"app.kubernetes.io/managed-by":"someone"}}}`,
		"/api/v1/namespaces/"+home+"/secrets/theirs", `{"type":"kubernetes.io/service-account-token"}`,
		"/apis/rbac.authorization.k8s.io/v1/namespaces/"+home+"/rolebindings/theirs", `{"roleRef":{"kind":"ClusterRole","name":"edit"},"subjects":[{"kind":"User","name":"jane"}]}`,
	)
	if ok, err := enforceCluster(t.Context(), k, "c1"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if got := s.Paths("theirs"); len(got) != 2 {
		t.Errorf("left of theirs: %q", got)
	}
}

// TestRightsReachTheClusterAtOnce takes a role away in a request, and waits
// for much less than the regular check.
func TestRightsReachTheClusterAtOnce(t *testing.T) {
	k, s := stage(t)
	Register(k)
	k.Tree("/api/v1/rbac/unit-test", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		apitest.Exec(t, k, `DELETE FROM rbac_user_roles WHERE id = 'g1'`)
		w.WriteHeader(http.StatusOK)
	}))
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go k.Keys.Run(ctx)
	go func() { defer close(done); k.Run(ctx) }()
	defer func() { stop(); <-done }()
	if _, _, err := give(t.Context(), k, cluster(t, k), "ann", "ann@example.test"); err != nil {
		t.Fatal(err)
	}
	for answered := false; !answered; time.Sleep(time.Millisecond) { // the keys take a moment
		w := httptest.NewRecorder()
		k.Answer(w, httptest.NewRequest(http.MethodDelete, "/api/v1/rbac/unit-test", nil))
		answered = w.Code == http.StatusOK
	}
	for end := time.Now().Add(20 * time.Second); len(s.Paths(accountName("ann"))) > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still there: %q", s.Paths(accountName("ann")))
		}
	}
}

func TestRelayTokens(t *testing.T) {
	k, s := stage(t)
	r := relayOf(k)
	cl := cluster(t, k)
	token, _, _, err := newToken(t.Context(), k, cl, "ann", "ann@example.test")
	if err != nil {
		t.Fatal(err)
	}
	look := func(cluster string) (pass, error) {
		return r.check(t.Context(), hashToken(k, token), cluster, "192.0.2.1")
	}
	p, err := look("c1")
	if err != nil || p.as.User == "" || len(p.as.Groups) == 0 || slices.Contains(p.as.Groups, "system:masters") {
		t.Fatalf("%+v, %v", p.as, err)
	}
	if len(s.Paths("/rolebindings/")) == 0 {
		t.Error("no binding was made for the groups")
	}
	for _, tt := range []struct{ name, cluster, set, back string }{
		{"another cluster", "c2", ``, ``},
		{"a disabled user", "c1", `UPDATE users SET enabled = false WHERE id = 'ann'`, `UPDATE users SET enabled = true WHERE id = 'ann'`},
		{"no second factor", "c1", `UPDATE users SET totp_enabled = false WHERE id = 'ann'`, `UPDATE users SET totp_enabled = true WHERE id = 'ann'`},
		{"a disabled tenant", "c1", `UPDATE tenants SET enabled = false`, `UPDATE tenants SET enabled = true`},
		{"the relay is off", "c1", `UPDATE kubernetes_clusters SET relay_enabled = false`, `UPDATE kubernetes_clusters SET relay_enabled = true`},
		{"no rights", "c1", `UPDATE rbac_user_roles SET scope_target = 'p9' WHERE id = 'g1'`, `UPDATE rbac_user_roles SET scope_target = 'p1' WHERE id = 'g1'`},
		{"expired", "c1", `UPDATE k8s_relay_tokens SET expires_at = '2020-01-01'`, `UPDATE k8s_relay_tokens SET expires_at = '2100-01-01'`},
		{"revoked", "c1", `UPDATE k8s_relay_tokens SET revoked_at = now()`, `UPDATE k8s_relay_tokens SET revoked_at = NULL`},
	} {
		if tt.set != "" {
			apitest.Exec(t, k, tt.set)
		}
		var no *refused
		if _, err := look(tt.cluster); !errors.As(err, &no) || no.status != http.StatusUnauthorized && no.status != http.StatusForbidden {
			t.Errorf("%s: %v", tt.name, err)
		}
		if tt.back != "" {
			apitest.Exec(t, k, tt.back)
		}
		if _, err := look("c1"); err != nil {
			t.Fatalf("after %s: %v", tt.name, err)
		}
	}

	// A check that ends after the token was taken back lets nobody in.
	hash := hashToken(k, token)
	r.end([]string{p.token})
	if _, err := r.admit(t.Context(), token, hash, "c1", "192.0.2.1"); !errors.Is(err, errInvalid) {
		t.Errorf("a token that was taken back: %v", err)
	}
	if _, ok := r.begin(&call{pass: p, hash: hash}); ok {
		t.Error("a call began with a token that was taken back")
	}
	// Many guesses from one address are not even looked up.
	for range mostRefusals {
		_, _ = r.admit(t.Context(), "pxck_"+strings.Repeat("x", 43), "guess", "c1", "192.0.2.9")
	}
	var no *refused
	if _, err := r.admit(t.Context(), "pxck_"+strings.Repeat("x", 43), "guess", "c1", "192.0.2.9"); !errors.As(err, &no) || no.status != http.StatusTooManyRequests {
		t.Errorf("after many guesses: %v", err)
	}
}

func TestRelayEndsOpenCalls(t *testing.T) {
	k, _ := stage(t)
	r := relayOf(k)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	c := &call{pass: pass{token: "t1", cluster: cluster(t, k), until: time.Now().Add(time.Hour)}, hash: "h", stop: stop}
	r.allowed[[2]string{"h", "c1"}] = c.pass
	done, ok := r.begin(c)
	if !ok {
		t.Fatal("not begun")
	}
	if n := r.end([]string{"t2"}); n != 0 || ctx.Err() != nil {
		t.Error("the call of another token ended")
	}
	if n := r.end([]string{"t1"}); n != 1 || ctx.Err() == nil {
		t.Errorf("%d calls ended", n)
	}
	done()
}

func TestRelayPaths(t *testing.T) {
	for sent, want := range map[string]string{
		"/k8s-relay/c1/api/v1/pods":             "/api/v1/pods",
		"/k8s-relay/c1/version":                 "/version",
		"/k8s-relay/c1/apis/a%20b/":             "/apis/a%20b/",
		"/k8s-relay/c1/api/../metrics":          "",
		"/k8s-relay/c1/api/%2e%2e/metrics":      "",
		"/k8s-relay/c1/api/v1%2f..%2f..%2fx":    "",
		"/k8s-relay/c1/api//v1":                 "",
		"/k8s-relay/c1/metrics":                 "",
		"/k8s-relay/c1/%61pi/v1":                "/%61pi/v1",
		"/k8s-relay//api":                       "",
		"/k8s-relay/a.b/api":                    "",
		"/k8s-relay/c1/":                        "",
		"/k8s-relay/c1/api/v1/%zz":              "",
		"/k8s-relay/c1/logs/kube-apiserver.log": "",
	} {
		_, got, err := target(sent)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q, %v", sent, got, err)
		}
	}
}

func TestDescribe(t *testing.T) {
	for _, tt := range []struct{ method, address, want string }{
		{"GET", "/api/v1/namespaces/a/pods/web/log?follow=true", "logs pods a web false"},
		{"GET", "/api/v1/pods?watch=1", "watch pods   false"},
		{"GET", "/api/v1/watch/pods", "watch pods   false"},
		{"POST", "/api/v1/namespaces/a/pods/web/exec?command=secret", "exec pods a web true"},
		{"GET", "/api/v1/namespaces/a/pods/web/exec", "exec pods a web true"},
		{"DELETE", "/apis/apps/v1/namespaces/a/deployments/web", " deployments a web true"},
		{"PATCH", "/apis/apps/v1/namespaces/a/deployments/web?dryRun=All", " deployments a web false"},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", " selfsubjectaccessreviews   false"},
		{"PUT", "/api/v1/namespaces/a/finalize", " namespaces  a true"},
		{"GET", "/version", "    false"},
	} {
		r, err := http.NewRequest(tt.method, tt.address, nil)
		if err != nil {
			t.Fatal(err)
		}
		d := describe(r, r.URL.Path)
		changes := map[bool]string{true: "true", false: "false"}[d.changes]
		if got := strings.Join([]string{d.kind, d.resource, d.namespace, d.name, changes}, " "); got != tt.want {
			t.Errorf("%s %s: %q, want %q", tt.method, tt.address, got, tt.want)
		}
	}
}

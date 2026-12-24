package k8sregistry

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// internet answers requests for any host and remembers them.
type internet struct {
	answers map[string]string // by "METHOD url": "status link body"
	seen    []string
}

func (n *internet) RoundTrip(r *http.Request) (*http.Response, error) {
	call := r.Method + " " + r.URL.String()
	line := call
	if a := r.Header.Get("Authorization"); a != "" {
		line += " " + a
	}
	if r.Body != nil {
		raw, _ := io.ReadAll(r.Body)
		line += " " + string(raw)
	}
	n.seen = append(n.seen, line)
	parts := strings.SplitN(n.answers[call], " ", 3)
	if len(parts) < 3 {
		parts = []string{"404", "-", "{}"}
	}
	w := httptest.NewRecorder()
	if parts[1] != "-" {
		w.Header().Set("Link", parts[1])
	}
	if parts[0] == "401" {
		w.Header().Set("WWW-Authenticate", parts[2])
	}
	var status int
	_, _ = fmt.Sscan(parts[0], &status)
	w.WriteHeader(status)
	_, _ = w.WriteString(parts[2])
	return w.Result(), nil
}

func on(r remote, n *internet) adapter {
	a := open(r, k8s.Guard{})
	switch a := a.(type) {
	case *githubAPI:
		a.http.Transport = n
	case *hubAPI:
		a.http.Transport = n
	case *plainAPI:
		a.http.Transport = n
	}
	return a
}

func shown(l listing) string {
	raw, _ := json.Marshal(l.items)
	return fmt.Sprintf("%s %t", raw, l.cut)
}

func str(s string) *string { return &s }

func TestGitHub(t *testing.T) {
	const packages = "GET https://api.github.com/users/team/packages?package_type=container&per_page=100&page="
	const tags = "https://ghcr.io/v2/team/web/tags/list?n=100"
	n := &internet{answers: map[string]string{
		packages + "1": `200 <https://api.github.com/x?page=2>;rel="next" [{"name":"Web","updated_at":"now"}]`,
		packages + "2": `200 - [{"name":"api"}]`,
		"GET " + tags:  `401 - Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:team/web:pull,push"`,
		"GET https://ghcr.io/token?scope=repository%3Ateam%2Fweb%3Apull%2Cpush&service=ghcr.io": `200 - {"token":"T"}`,
	}}
	r := remote{Kind: ghcr, URL: "https://api.github.com", Host: "ghcr.io", Namespace: str("Team"), Username: str("u"), Secret: "s"}
	got, err := on(r, n).repositories(t.Context())
	if err != nil || shown(got) != `[{"name":"team/web","ref":"team/web","updatedAt":"now"},{"name":"team/api","ref":"team/api"}] false` {
		t.Errorf("%s, %v", shown(got), err)
	}
	if len(n.seen) != 3 || !strings.HasPrefix(n.seen[0], "GET https://api.github.com/orgs/team/") || !strings.HasSuffix(n.seen[0], "Bearer s") {
		t.Errorf("calls: %q", n.seen)
	}
	n.seen = nil
	if _, err := on(r, n).tags(t.Context(), "team/web"); !isFailure(err, noAccess) {
		t.Error(err)
	}
	if want := []string{"GET " + tags, "GET https://ghcr.io/token?scope=repository%3Ateam%2Fweb%3Apull%2Cpush&service=ghcr.io Basic dTpz", "GET " + tags + " Bearer T"}; !slices.Equal(n.seen, want) {
		t.Errorf("calls: %q", n.seen)
	}
}

func TestDockerHub(t *testing.T) {
	const repositories = "GET https://hub.docker.com/v2/namespaces/team/repositories?page_size=100&page="
	n := &internet{answers: map[string]string{
		"POST https://hub.docker.com/v2/auth/token": `200 - {"access_token":"T"}`,
		repositories + "1":                          `200 - {"next":"more","results":[{"name":"Web","last_updated":null}]}`,
		repositories + "2":                          `403 - {}`,
		"GET https://hub.docker.com/v2/namespaces/team/repositories/web/tags?page_size=100&page=1": `200 - {"results":[{"name":"1","digest":"d","full_size":5}]}`,
	}}
	r := remote{Kind: dockerHub, URL: "https://hub.docker.com", Host: hubHost, Namespace: str("team")}
	got, err := on(r, n).repositories(t.Context())
	if err != nil || shown(got) != `[{"name":"team/web","ref":"team/web","updatedAt":null}] true` {
		t.Errorf("without an account: %s, %v", shown(got), err)
	}
	r.Username, r.Secret = str("u"), "s"
	n.seen = nil
	if _, err := on(r, n).repositories(t.Context()); !isFailure(err, noAccess) {
		t.Errorf("with an account: %v", err)
	}
	if len(n.seen) != 3 || n.seen[0] != `POST https://hub.docker.com/v2/auth/token {"identifier":"u","secret":"s"}` || !strings.HasSuffix(n.seen[2], "Bearer T") {
		t.Errorf("calls: %q", n.seen)
	}
	if got, err := on(r, n).tags(t.Context(), "team/web"); err != nil || shown(got) != `[{"digest":"d","name":"1","size":5}] false` {
		t.Errorf("tags: %s, %v", shown(got), err)
	}
}

// The credentials do not go where a registry points.
func TestPagesElsewhere(t *testing.T) {
	const first = "https://r.test/v2/_catalog?n=100"
	for _, link := range []string{`<https://evil.example/v2/_catalog>;rel="next"`, `<http://r.test/v2/_catalog>;rel=next`, `<//evil.example/x>;rel=next`} {
		n := &internet{answers: map[string]string{"GET " + first: "200 " + link + ` {"repositories":["a"]}`}}
		got, err := on(remote{Kind: generic, URL: "https://r.test", Username: str("u"), Secret: "s"}, n).repositories(t.Context())
		if err != nil || shown(got) != `[{"name":"a","ref":"a"}] true` || len(n.seen) != 1 {
			t.Errorf("%s: %s, %v, %q", link, shown(got), err, n.seen)
		}
	}
	n := &internet{answers: map[string]string{"GET " + first: `401 - Bearer realm="http://r.test/token"`}}
	if _, err := on(remote{Kind: generic, URL: "https://r.test", Username: str("u"), Secret: "s"}, n).repositories(t.Context()); !isFailure(err, badURL) || len(n.seen) != 1 {
		t.Errorf("a token without encryption: %v, %q", err, n.seen)
	}
}

func TestRepository(t *testing.T) {
	for name, want := range map[string]bool{"a": true, "a/b-c_d.e/f0": true, "": false, "a/../b": false, "a//b": false, "/a": false, "a/": false, "A": false, "a?b": false, "a/.b": false, strings.Repeat("a", 256): false} {
		if got := repository(name) == nil; got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
}

func TestParseImage(t *testing.T) {
	for image, want := range map[string]string{
		"nginx": "docker.io library/nginx  ", "nginx:1.2": "docker.io library/nginx 1.2 ", "Team/App@sha256:a": "docker.io team/app  sha256:a", "index.docker.io/x": "docker.io library/x  ",
		"localhost/x:1": "localhost x 1 ", "r.test:5000/a/b:1@d": "r.test:5000 a/b 1 d", "r.test/": "", "a//b": "", "a b": "", "": "", "r.test:5000/a": "r.test:5000 a  ",
	} {
		r, ok := parseImage(image)
		if got := strings.Join([]string{r.host, r.repository, r.tag, r.digest}, " "); ok != (want != "") || ok && got != want {
			t.Errorf("%q: %q, %v", image, got, ok)
		}
	}
}

func TestCurrent(t *testing.T) {
	r := remote{Host: hubHost, Username: str("u<"), Secret: "s"}
	config, err := r.dockerConfig()
	if err != nil || string(config) != `{"auths":{"https://index.docker.io/v1/":{"username":"u<","password":"s","auth":"dTw6cw=="}}}` {
		t.Errorf("%s, %v", config, err)
	}
	for text, want := range map[string]bool{
		string(config): true, `{"auths":{"https://index.docker.io/v1/":{"auth":"dTw6cw=="}}}`: true, `{"auths":{"https://index.docker.io/v1/":{"username":"u<","auth":"dTw6cw=="}}}`: false,
		`{"auths":{"docker.io":{"auth":"dTw6cw=="}}}`: false, `{"auths":{"https://index.docker.io/v1/":null}}`: false, `[]`: false, ``: false,
	} {
		if r.current([]byte(text)) != want {
			t.Errorf("%s: %v", text, !want)
		}
	}
	if (remote{Host: hubHost}).current([]byte(`{"auths":{"https://index.docker.io/v1/":{"username":"","password":""}}}`)) {
		t.Error("a registry without credentials has none to hold")
	}
}

func statusOf(err error) (int, string) {
	var r *api.Refusal
	if !errors.As(err, &r) {
		return 0, fmt.Sprint(err)
	}
	raw, _ := json.Marshal(r.Body)
	return r.Status, string(raw)
}

// A registry gets another address and secret while an edit without a secret
// waits. The new secret must not go to the old address.
func TestSecretStaysWithItsRegistry(t *testing.T) {
	k := apitest.New(t)
	first, _ := k.Keys.Encrypt("first")
	second, _ := k.Keys.Encrypt("second")
	apitest.Exec(t, k, `INSERT INTO container_registries (id, tenant_id, name, kind, api_url, registry_host, username, secret_enc, updated_at) VALUES ('r1', 'default', 'r', 'generic', 'https://127.0.0.1:1', '127.0.0.1:1', 'u', '`+first+`', now())`)
	err := apitest.Behind(t, k, []string{`UPDATE container_registries SET api_url = 'https://127.0.0.2:1', secret_enc = '` + second + `' WHERE id = 'r1'`}, func() error {
		return update(apitest.Call(t, k, `{"name":"r","kind":"generic","apiUrl":"https://127.0.0.1:1","username":"u"}`, "id", "r1"))
	})
	if status, body := statusOf(err); status != 400 || body != `{"error":"secret_required"}` {
		t.Errorf("%d %s", status, body)
	}
}

func TestTenantGuard(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k, `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c1', 'c', 'pve', 'https://10.99.98.97:8006', 'x', now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`)
	c := apitest.Call(t, k, "")
	g, err := k8s.TenantGuard(c)
	if err != nil || g.Also != nil {
		t.Errorf("the provider: %v", err)
	}
	c.Caller.Tenant = "acme"
	if g, err = k8s.TenantGuard(c); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"10.99.98.97": true, "10.99.98.96": false, "127.0.0.1": true} {
		if got := g.Also(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
	if _, err := g.Resolve(t.Context(), "::ffff:10.99.98.97"); !errors.Is(err, k8s.ErrBlocked) {
		t.Errorf("written another way: %v", err)
	}
	k2 := apitest.New(t)
	k2.DB.Close()
	c = apitest.Call(t, k2, "")
	c.Caller.Tenant = "acme"
	if _, err := k8s.TenantGuard(c); err == nil {
		t.Error("a lost database lets a tenant go anywhere")
	}
}

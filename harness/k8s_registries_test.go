package harness

import (
	"encoding/base64"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func init() {
	for name, steps := range map[string][]Step{"k8s-registries": kbRegistries(), "k8s-registry-reads": kbRegistryReads(), "k8s-pull-secrets": kbPullSecrets()} {
		scenarios[name], licensed[name] = steps, true
	}
}

// kbRegistry is a stand-in for a registry of images. It is a plain one at its
// root, a Harbor under /harbor and a GitLab under /gitlab.
type kbRegistry struct {
	url    string
	mu     sync.Mutex
	calls  []string
	broken map[string]func(http.ResponseWriter) // by path
}

const kbRegistriesAt = "/api/v1/k8s/registries"

var kbRegistryOf sync.Map // *kbRegistry by *Side

func kbHasRegistry(t testing.TB, s *Side) {
	r := &kbRegistry{broken: map[string]func(http.ResponseWriter){}}
	server, ca, _, _ := lanServer(t, r)
	r.url = server.URL
	kbRegistryOf.Store(s, r)
	s.AddStandIn("registry", r.url, func() []string {
		r.mu.Lock()
		defer r.mu.Unlock()
		out := r.calls
		r.calls = nil
		return out
	})
	host := strings.TrimPrefix(r.url, "https://")
	lan, _, _ := strings.Cut(host, ":")
	s.mask.hide(strings.TrimSpace(ca), "<registry ca, trimmed>", host, "<registry host>", lan, "<lan>")
	s.mask.fixed[kbBase64(`{"auths":{"`+host+`":{"username":"ro<bot>","password":"hush","auth":"`+kbBase64("ro<bot>:hush")+`"}}}`)] = "<docker config of ro<bot>>"
	s.variables["registry ca"], s.variables["registry host"], s.variables["lan"] = kbInText(ca), host, lan
}

func kbBase64(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }

func kbBreak(path string, how func(http.ResponseWriter)) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		v, _ := kbRegistryOf.Load(s)
		r := v.(*kbRegistry)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.broken = map[string]func(http.ResponseWriter){path: how}
	}
}

func kbStatus(status int) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { w.WriteHeader(status) }
}

func (r *kbRegistry) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	path := q.URL.Path
	call := obj{"method": q.Method, "path": q.URL.EscapedPath()}
	if len(q.URL.Query()) > 0 {
		query := obj{}
		for name, values := range q.URL.Query() {
			query[name] = strings.Join(values, " ")
		}
		call["query"] = query
	}
	for _, name := range []string{"Authorization", "Private-Token", "Accept", "User-Agent"} {
		if v := q.Header.Get(name); v != "" {
			call[name] = v
		}
	}
	if raw, _ := io.ReadAll(q.Body); len(raw) > 0 {
		call["body"] = string(raw)
	}
	r.mu.Lock()
	r.calls = append(r.calls, encode(call))
	broken := r.broken[path]
	r.mu.Unlock()
	if broken != nil {
		broken(w)
		return
	}
	answer := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, encode(v))
	}
	user, password, basic := q.BasicAuth()
	mine := basic && user == "robot" && password == "hush"
	page, _ := strconv.Atoi(q.URL.Query().Get("page"))
	switch {
	case path == "/token":
		if !mine && basic {
			w.WriteHeader(401)
			return
		}
		answer(obj{map[bool]string{true: "token", false: "access_token"}[mine]: "for-" + map[bool]string{true: "robot", false: "anyone"}[mine]})
	case strings.HasPrefix(path, "/v2/"):
		if !strings.HasPrefix(q.Header.Get("Authorization"), "Bearer for-") {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+r.url+`/token?keep=1",service="the registry, here"`)
			w.WriteHeader(401)
			return
		}
		switch path {
		case "/v2/":
			answer(obj{})
		case "/v2/_catalog":
			if q.URL.Query().Get("last") == "" {
				w.Header().Set("Link", `</v2/_catalog?n=100&last=shop%2Fweb>; rel="next"`)
				answer(obj{"repositories": list{"library/nginx", "shop/web"}})
				return
			}
			answer(obj{"repositories": list{"zeta"}})
		case "/v2/shop/web/tags/list":
			answer(obj{"name": "shop/web", "tags": list{"1.3", "1.4", "latest"}})
		case "/v2/shop/empty/tags/list":
			w.Header().Set("Link", `</v2/more>; rel=next`)
			answer(obj{"name": "shop/empty", "tags": nil})
		default:
			w.WriteHeader(404)
			answer(obj{"errors": list{obj{"code": "NAME_UNKNOWN"}}})
		}
	case strings.HasPrefix(path, "/harbor/api/v2.0/"):
		if !mine {
			w.WriteHeader(403)
			return
		}
		switch strings.TrimPrefix(q.URL.EscapedPath(), "/harbor/api/v2.0") {
		case "/repositories":
			w.Header().Set("X-Total-Count", "101")
			if page > 1 {
				answer(list{obj{"name": "team/last"}})
				return
			}
			all := list{}
			for i := range 100 {
				all = append(all, obj{"name": "team/app-" + strconv.Itoa(i), "artifact_count": i, "update_time": "2026-01-02T03:04:05.678Z"})
			}
			answer(all)
		case "/projects/team/repositories/a%252Fb/artifacts":
			answer(list{obj{"digest": "sha256:1", "size": 10, "push_time": "2026-01-02T03:04:05.678Z", "tags": list{obj{"name": "one", "push_time": "2026-01-03T03:04:05.678Z"}, obj{"name": "two"}}}, obj{"digest": "sha256:2", "tags": nil}})
		default:
			w.WriteHeader(404)
		}
	case strings.HasPrefix(path, "/gitlab/api/v4/"):
		switch strings.TrimPrefix(q.URL.EscapedPath(), "/gitlab/api/v4") {
		case "/groups/Team%2FApps/registry/repositories":
			if page == 1 {
				w.Header().Set("X-Next-Page", "2")
				answer(list{obj{"id": 7, "project_id": 3, "path": "Team/Apps/Web", "created_at": "2026-01-02T03:04:05.678Z", "tags_count": 2}})
				return
			}
			answer(list{obj{"id": 8, "project_id": 3, "path": "team/apps/api", "tags_count": nil}})
		case "/projects/3/registry/repositories/7/tags":
			answer(list{obj{"name": "v1", "path": "x"}, obj{"name": "v2"}})
		default:
			w.WriteHeader(404)
		}
	default:
		w.WriteHeader(404)
	}
}

func kbRegistryBody(name, kind string, more ...any) obj {
	body := obj{"name": name, "kind": kind, "apiUrl": "{{registry}}", "username": "robot", "secret": "hush", "caDataPem": "{{registry ca}}"}
	switch kind {
	case "harbor":
		body["apiUrl"] = "{{registry}}/harbor/"
	case "gitlab":
		body["apiUrl"], body["registryHost"], body["namespace"] = "{{registry}}/gitlab", "Images.Lab.Test", "Team/Apps"
	}
	for i := 0; i < len(more); i += 2 {
		body[more[i].(string)] = more[i+1]
	}
	return body
}

func kbRegistries() []Step {
	const at, one = kbRegistriesAt, kbRegistriesAt + "/{{plain}}"
	add := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", at, body, status) }
	edit := func(name, as string, body any, status int) Step { return tnSend(name, as, "PATCH", one, body, status) }
	plain := func(more ...any) obj { return kbRegistryBody("plain", "generic", more...) }
	stage := kbStage("nobody", "acme", "viewer", "member")
	stage = append(stage, Step{Name: "the registry starts", As: "admin", Method: "GET", Path: at, Status: 200, Before: kbHasRegistry})
	return append(stage,
		tnGet("visitor lists", "", at, 401),
		tnGet("no rights to list", "nobody", at, 403),
		tnGet("a member lists", "member", at, 403),
		add("visitor adds", "", plain(), 401),
		add("a viewer adds", "viewer", plain(), 403),
		add("a token that only reads adds", "", plain(), 403).tnBefore(tnTokens("reads: k8s:read", "writes: k8s:write")).tnWith("reads"),
		add("no name", "admin", plain("name", " "), 400),
		add("a long name", "admin", plain("name", strings.Repeat("é", 65)), 400),
		add("no kind", "admin", plain("kind", "nexus"), 400),
		add("plain http", "admin", plain("apiUrl", "http://a.test"), 400),
		add("a user in the address", "admin", plain("apiUrl", "https://a:b@c.test"), 400).tnBut("database.audit_logs.added.0.details.request.apiUrl", "Go keeps the password in an address out of the log."),
		add("a host with an underscore", "admin", plain("apiUrl", "https://a_b.test"), 400),
		add("no host for the images", "admin", kbRegistryBody("g", "gitlab", "registryHost", ""), 400),
		add("a namespace that moves", "admin", kbRegistryBody("g", "gitlab", "namespace", "a/../b"), 400),
		add("a long user", "admin", plain("username", strings.Repeat("a", 256)), 400),
		add("something that is no certificate", "admin", plain("caDataPem", "hush"), 400),
		add("GitHub without a token", "admin", obj{"name": "gh", "kind": "ghcr", "namespace": "Team"}, 400),
		add("Docker Hub without a namespace", "admin", obj{"name": "hub", "kind": "dockerhub"}, 400),
		tnRaw("no JSON", "admin", "POST", at, "[", 400),
		add("a plain registry", "admin", plain(), 201).tnSave("plain", "registry.id"),
		add("the same name", "admin", plain(), 409),
		add("a Harbor made by a token", "", kbRegistryBody("Harbor", "harbor"), 201).tnWith("writes"),
		add("a GitLab", "admin", kbRegistryBody("gitlab", "gitlab", "apiUrl", " HTTPS://{{registry host}}/x/../gitlab// "), 201),
		add("wrong credentials", "admin", plain("name", "wrong", "secret", "other"), 201),
		add("an unknown certificate", "admin", plain("name", "untrusted", "caDataPem", ""), 201),
		add("an unknown certificate that is accepted", "admin", plain("name", "insecure", "caDataPem", "", "insecureSkipTlsVerify", true, "username", "", "secret", ""), 201),
		add("a loopback address", "admin", plain("name", "loop", "apiUrl", "https://127.0.0.1:1"), 201),
		add("nobody there", "admin", plain("name", "gone", "apiUrl", "https://{{lan}}:1"), 201),
		add("an address of the provider", "acme", plain(), 201),
		tnGet("list", "admin", at, 200),
		tnGet("a viewer lists", "viewer", at, 200),
		tnGet("a token lists", "", at, 200).tnWith("reads"),
		tnGet("another tenant lists", "acme", at, 200),
		edit("visitor changes", "", plain(), 401),
		edit("a viewer changes", "viewer", plain(), 403),
		edit("another tenant changes", "acme", plain(), 404),
		tnSend("no such registry", "admin", "PATCH", at+"/none", plain(), 404),
		edit("nothing", "admin", obj{}, 400),
		edit("another address without the secret", "admin", plain("apiUrl", "https://evil.example", "secret", ""), 400),
		edit("no check of the certificate without the secret", "admin", plain("insecureSkipTlsVerify", true, "secret", ""), 400),
		edit("another certificate without the secret", "admin", plain("caDataPem", "", "secret", ""), 400),
		edit("keep the secret and the certificate", "admin", plain("name", "Plain", "caDataPem", "", "keepCa", true, "secret", "", "namespace", "ignored"), 200),
		edit("a name that is taken", "admin", plain("name", "Harbor"), 409),
		edit("take the secret away", "admin", plain("username", "", "secret", "", "clearSecret", true), 200),
		edit("another secret", "", plain(), 200).tnWith("writes"),
		tnSend("a viewer checks", "viewer", "POST", one+"/check", nil, 403),
		tnSend("another tenant checks", "acme", "POST", one+"/check", nil, 404),
		tnSend("check", "admin", "POST", one+"/check", nil, 200),
		tnSend("check one that fails", "admin", "POST", one+"/check", nil, 200).tnBefore(kbBreak("/v2/", kbStatus(500))),
		tnSend("a token checks one that moves", "", "POST", one+"/check", nil, 200).tnWith("writes").tnBefore(kbBreak("/v2/", func(w http.ResponseWriter) {
			w.Header().Set("Location", "/token")
			w.WriteHeader(302)
		})),
		tnSend("check one that says too much", "admin", "POST", one+"/check", nil, 200).tnBefore(kbBreak("/v2/", func(w http.ResponseWriter) { _, _ = io.WriteString(w, strings.Repeat("x", 5<<20+1)) })),
		tnSend("a viewer deletes", "viewer", "DELETE", one, nil, 403),
		tnSend("another tenant deletes", "acme", "DELETE", one, nil, 404),
		tnSend("delete", "admin", "DELETE", one, nil, 200),
		tnSend("delete again", "admin", "DELETE", one, nil, 404),
	)
}

func kbRegistryReads() []Step {
	const at = kbRegistriesAt
	add := func(name, variable string, body obj) Step {
		return tnSend(name, "admin", "POST", at, body, 201).tnSave(variable, "registry.id")
	}
	first := add("a plain registry", "plain", kbRegistryBody("plain", "generic"))
	first.Before = kbHasRegistry
	const plain = at + "/{{plain}}"
	pull := func(k *Kube, ns, name, config string, annotations obj) {
		k.Put("/api/v1/namespaces/"+ns+"/secrets/"+name, obj{"type": "kubernetes.io/dockerconfigjson", "metadata": obj{"labels": obj{"app.kubernetes.io/managed-by": "proxcenter"}, "annotations": annotations}, "data": obj{".dockerconfigjson": config}})
	}
	return append(kbStage("nobody", "acme", "viewer", "member", "far"),
		first, add("a Harbor", "harbor", kbRegistryBody("harbor", "harbor")), add("a GitLab", "gitlab", kbRegistryBody("gitlab", "gitlab")),
		add("one that holds what the shop runs", "shop", kbRegistryBody("shop", "gitlab", "registryHost", "registry.example.test")),
		tnGet("visitor", "", plain+"/repositories", 401),
		tnGet("no rights", "nobody", plain+"/repositories", 403),
		tnGet("a member", "member", plain+"/repositories", 403),
		tnGet("another tenant", "acme", plain+"/repositories", 404),
		tnGet("a token", "", plain+"/repositories", 200).tnBefore(tnTokens("reads: k8s:read")).tnWith("reads"),
		tnGet("a viewer", "viewer", plain+"/repositories", 200),
		tnGet("repositories of a Harbor", "admin", at+"/{{harbor}}/repositories", 200),
		tnGet("repositories of a GitLab", "admin", at+"/{{gitlab}}/repositories", 200),
		tnGet("repositories that are none", "admin", plain+"/repositories", 502).tnBefore(kbBreak("/v2/_catalog", func(w http.ResponseWriter) { _, _ = io.WriteString(w, "<html>") })),
		tnGet("repositories that are refused", "admin", plain+"/repositories", 502).tnBefore(kbBreak("/v2/_catalog", kbStatus(403))),
		tnGet("no token", "admin", plain+"/repositories", 502).tnBefore(kbBreak("/token", kbStatus(403))),
		tnGet("a token that is none", "admin", plain+"/repositories", 502).tnBefore(kbBreak("/token", func(w http.ResponseWriter) { _, _ = io.WriteString(w, "{}") })),
		tnGet("a challenge for a password", "admin", plain+"/repositories", 502).tnBefore(kbBreak("/v2/_catalog", func(w http.ResponseWriter) {
			w.Header().Set("WWW-Authenticate", "Basic realm=here")
			w.WriteHeader(401)
		})),
		tnGet("no repository", "admin", plain+"/tags", 400).tnBefore(kbBreak("", nil)),
		tnGet("a repository that moves", "admin", plain+"/tags?ref=a/../b", 400),
		tnGet("a repository with a query", "admin", plain+"/tags?ref=a%3Fb", 400),
		tnGet("a repository that is gone", "admin", plain+"/tags?ref=shop/none", 502),
		tnGet("tags", "admin", plain+"/tags?ref=shop/web", 200),
		tnGet("no tags", "viewer", plain+"/tags?ref=shop/empty", 200),
		tnGet("tags of a Harbor", "admin", at+"/{{harbor}}/tags?ref=team/a/b", 200),
		tnGet("tags of a Harbor without a project", "admin", at+"/{{harbor}}/tags?ref=team", 400),
		tnGet("tags of a GitLab", "admin", at+"/{{gitlab}}/tags?ref=3:7", 200),
		tnGet("tags of a GitLab by name", "admin", at+"/{{gitlab}}/tags?ref=team/apps", 400),
		tnGet("a member reads tags", "member", plain+"/tags?ref=shop/web", 403),
		tnGet("another tenant reads tags", "acme", plain+"/tags?ref=shop/web", 404),
		tnGet("a token reads tags", "", plain+"/tags?ref=shop/web", 200).tnWith("reads"),
		tnGet("a member reads the use", "member", plain+"/usage", 403),
		tnGet("another tenant reads the use", "acme", plain+"/usage", 404),
		tnGet("who uses it", "admin", at+"/{{shop}}/usage", 200).tnBefore(tnSQL(`UPDATE kubernetes_clusters SET api_server_url = 'https://{{lan}}:1' WHERE id = 'c-far'`)),
		tnGet("a viewer sees one cluster", "viewer", at+"/{{shop}}/usage", 200),
		tnGet("who may see another cluster", "far", at+"/{{shop}}/usage", 200),
		tnGet("nobody uses it", "", plain+"/usage", 200).tnWith("reads"),
		tnGet("a member reads the secrets", "member", plain+"/pull-secrets", 403),
		tnGet("another tenant reads the secrets", "acme", plain+"/pull-secrets", 404),
		tnGet("no secrets", "admin", plain+"/pull-secrets", 200),
		tnGet("secrets", "admin", plain+"/pull-secrets", 200).tnBefore(func(t testing.TB, s *Side) {
			k, host := kbKube(s), s.variables["registry host"]
			config := func(auth obj) string { return kbBase64(encode(obj{"auths": obj{host: auth}})) }
			id := obj{"proxcenter.io/registry-id": s.variables["plain"], "proxcenter.io/registry": "old name"}
			pull(k, "shop", "good", config(obj{"username": "robot", "password": "hush"}), id)
			pull(k, "shop", "auth", config(obj{"auth": kbBase64("robot:hush")}), id)
			pull(k, "shop", "stale", config(obj{"username": "robot", "password": "old"}), id)
			pull(k, "side", "named", kbBase64("nonsense"), obj{"proxcenter.io/registry": "plain"})
			pull(k, "side", "other", config(obj{}), obj{"proxcenter.io/registry": "plain", "proxcenter.io/registry-id": "another"})
			k.Put("/api/v1/namespaces/shop/serviceaccounts/builder", obj{"imagePullSecrets": list{obj{"name": "good"}}})
			k.Put("/api/v1/namespaces/shop/serviceaccounts/Alpha", obj{"imagePullSecrets": list{obj{"name": "good"}, obj{"name": "x"}}})
		}),
		tnGet("a viewer sees the secrets of one cluster", "viewer", plain+"/pull-secrets", 200),
		tnGet("the cluster refuses the secrets", "", plain+"/pull-secrets", 200).tnWith("reads").tnBefore(kbRefuse("GET /api/v1/secrets", 403)),
	)
}

func kbPullSecrets() []Step {
	const at = kbOne + "/pull-secrets"
	body := func(more ...any) obj {
		out := obj{"registryId": "{{plain}}", "namespace": "shop", "name": "pull-plain"}
		for i := 0; i < len(more); i += 2 {
			out[more[i].(string)] = more[i+1]
		}
		return out
	}
	write := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", at, body, status) }
	remove := func(name, as, query string, status int) Step {
		return tnSend(name, as, "DELETE", at+query, nil, status)
	}
	const mine = "?namespace=shop&name=pull-plain"
	const secret, account = "/api/v1/namespaces/shop/secrets/pull-plain", "/api/v1/namespaces/shop/serviceaccounts/default"
	first := tnSend("a registry", "admin", "POST", kbRegistriesAt, kbRegistryBody("plain", "generic", "username", "ro<bot>"), 201).tnSave("plain", "registry.id")
	first.Before = kbHasRegistry
	return append(kbStage("nobody", "acme", "viewer", "far", "owner"),
		first,
		tnSend("a registry without a user", "admin", "POST", kbRegistriesAt, kbRegistryBody("open", "generic", "username", "", "secret", ""), 201).tnSave("open", "registry.id"),
		tnSend("a registry of another tenant", "acme", "POST", kbRegistriesAt, kbRegistryBody("theirs", "generic"), 201).tnSave("theirs", "registry.id"),
		write("visitor writes", "", body(), 401),
		write("no rights to write", "nobody", body(), 403),
		write("a viewer writes", "viewer", body(), 403),
		write("a grant on another cluster writes", "far", body(), 403),
		write("a project owner writes", "owner", body(), 403),
		write("another tenant writes", "acme", body("registryId", "{{theirs}}"), 404),
		write("a token that only reads writes", "", body(), 403).tnBefore(tnTokens("reads: k8s:read", "writes: k8s:write")).tnWith("reads"),
		tnRaw("no JSON", "admin", "POST", at, "{", 400),
		write("no registry", "admin", body("registryId", ""), 400),
		write("no namespace", "admin", body("namespace", "a/b"), 400),
		write("no name", "admin", body("name", "A"), 400),
		write("a service account that moves", "admin", body("serviceAccount", "../x"), 400),
		write("a registry that is gone", "admin", body("registryId", "none"), 404),
		write("the registry of another tenant", "admin", body("registryId", "{{theirs}}"), 404),
		write("a registry without credentials", "admin", body("registryId", "{{open}}"), 400),
		write("a service account that is gone", "admin", body("serviceAccount", "none"), 404),
		write("a namespace that is gone", "admin", body("namespace", "none"), 404),
		write("a secret", "admin", body(), 201),
		write("again, for a service account", "admin", body("serviceAccount", "default"), 200),
		write("again, by a token", "", body("serviceAccount", "default"), 200).tnWith("writes"),
		write("for the first secret of a service account", "admin", body("serviceAccount", "builder", "name", "other.name"), 201).tnBefore(kbOn(func(k *Kube) { k.Put("/api/v1/namespaces/shop/serviceaccounts/builder", obj{}) })),
		write("a secret of someone else", "admin", body("name", "db"), 409),
		write("the cluster refuses the secret", "admin", body("name", "third"), 403).tnBefore(kbRefuse("POST /api/v1/namespaces/shop/secrets", 403)),
		write("the cluster refuses the service account", "admin", body("serviceAccount", "builder"), 502).tnBefore(tnBoth(kbRefuse("POST /api/v1/namespaces/shop/secrets", 0), kbRefuse("PATCH /api/v1/namespaces/shop/serviceaccounts/builder", 500))),
		remove("visitor removes", "", mine, 401),
		remove("a viewer removes", "viewer", mine, 403),
		remove("another tenant removes", "acme", mine, 404),
		remove("a token that only reads removes", "", mine, 403).tnWith("reads"),
		remove("remove nothing", "admin", "", 400),
		remove("remove a name that moves", "admin", "?namespace=shop&name=a/b", 400),
		remove("remove one that is gone", "admin", "?namespace=shop&name=none", 404),
		remove("remove a secret of someone else", "admin", "?namespace=shop&name=db", 409),
		remove("the cluster refuses to remove", "admin", mine, 403).tnBefore(kbRefuse("PATCH "+account, 403)),
		remove("remove", "admin", mine, 200).tnBefore(kbRefuse("PATCH "+account, 0)),
		remove("remove by a token", "", "?namespace=shop&name=other.name", 200).tnWith("writes").tnBefore(kbRefuse("PATCH /api/v1/namespaces/shop/serviceaccounts/builder", 0)),
		write("the cluster is down", "admin", body(), 502).tnBefore(kbOn(func(k *Kube) { k.Down(true) })),
		remove("the cluster is down to remove", "admin", mine, 502),
	)
}

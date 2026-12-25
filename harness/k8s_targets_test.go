package harness

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func init() {
	for name, steps := range map[string][]Step{"k8s-backup-targets": kbTargets(), "k8s-settings": kbSettings()} {
		scenarios[name], licensed[name] = steps, true
	}
}

// kbS3 is a stand-in for a store of backups. It is there with and without TLS.
type kbS3 struct {
	mu     sync.Mutex
	calls  []string
	status int
}

func (b *kbS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The signature depends on the time and is checked by a unit test.
	signed, _, _ := strings.Cut(r.Header.Get("Authorization"), ", Signature=")
	credential, rest, _ := strings.Cut(signed, "/")
	_, scope, _ := strings.Cut(rest, "/") // after the date
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, encode(obj{"method": r.Method, "path": r.URL.EscapedPath(), "query": r.URL.RawQuery, "signed": credential + " " + scope, "agent": r.Header.Get("User-Agent"), "hash": r.Header.Get("X-Amz-Content-Sha256")[:8]}))
	w.Header().Set("Location", "/elsewhere")
	w.WriteHeader(b.status)
}

var kbStores sync.Map // *kbS3 by *Side

func kbHasS3(t testing.TB, s *Side) {
	b := &kbS3{status: 200}
	safe, _, _, _ := lanServer(t, b)
	open := httptest.NewUnstartedServer(b)
	_ = open.Listener.Close()
	open.Listener = kbListen(t)
	open.Start()
	t.Cleanup(open.Close)
	kbStores.Store(s, b)
	host := strings.TrimPrefix(safe.URL, "https://")
	plain := strings.TrimPrefix(open.URL, "http://")
	s.AddStandIn("s3", host, func() []string {
		b.mu.Lock()
		defer b.mu.Unlock()
		out := b.calls
		b.calls = nil
		return out
	})
	lan, _, _ := strings.Cut(host, ":")
	end := s.variables["cluster"]
	s.mask.hide("-"+end[len(end)-8:], "-<end of the cluster>", plain, "<s3 without TLS>", lan, "<lan>")
	s.variables["s3 plain"], s.variables["lan"] = plain, lan
}

func kbS3Says(status int) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		v, _ := kbStores.Load(s)
		b := v.(*kbS3)
		b.mu.Lock()
		defer b.mu.Unlock()
		b.status = status
	}
}

func kbTargets() []Step {
	const at = "/api/v1/k8s/backup-targets"
	const one = at + "/{{target}}"
	target := func(more ...any) obj {
		body := obj{"name": "offsite", "endpoint": "{{s3}}", "bucket": "backups", "region": "eu-1", "folder": "/lab/k8s/", "skipTlsVerify": true, "accessKey": " key ", "secretKey": "hush"}
		for i := 0; i < len(more); i += 2 {
			body[more[i].(string)] = more[i+1]
		}
		return body
	}
	add := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", at, body, status) }
	edit := func(name, as string, body any, status int) Step { return tnSend(name, as, "PATCH", one, body, status) }
	test := func(name, as string, body any) Step { return tnSend(name, as, "POST", at+"/test", body, 200) }
	stage := kbStage("nobody", "acme", "viewer", "far")
	stage = append(stage, Step{Name: "the store starts", As: "admin", Method: "GET", Path: at, Status: 200, Before: kbHasS3})
	const secret = "/api/v1/namespaces/kube-system/secrets/pxc-etcd-s3"
	const velero = "/api/v1/namespaces/velero/secrets/pxc-velero-s3"
	ours := obj{"metadata": obj{"labels": obj{"app.kubernetes.io/managed-by": "proxcenter"}}, "data": obj{"cloud": "b2xk"}}
	install := func(k *Kube) {
		k.Put("/api/v1/namespaces/velero", obj{"metadata": obj{}})
		k.Put("/apis/apps/v1/namespaces/velero/deployments/velero", kbDeployment(1, obj{"app": "velero"}))
	}
	reads := func(s Step) Step { return s.tnBut("kube reads", kbReads) }
	return append(stage,
		tnGet("visitor lists", "", at, 401),
		tnGet("no rights to list", "nobody", at, 403),
		tnGet("a viewer lists", "viewer", at, 403),
		tnGet("a grant on one cluster lists", "far", at, 403),
		tnGet("a token lists", "", at, 401).tnBefore(tnTokens("writes: k8s:read k8s:write")).tnWith("writes"),
		add("visitor adds", "", target(), 401),
		add("a viewer adds", "viewer", target(), 403),
		tnRaw("no JSON", "admin", "POST", at, "{", 400),
		add("no name", "admin", target("name", ""), 400),
		add("an address with a scheme", "admin", target("endpoint", "https://s3.test"), 400),
		add("a bucket in capitals", "admin", target("bucket", "Backups"), 400),
		add("a folder that moves", "admin", target("folder", "a//b"), 400),
		add("a region with a space", "admin", target("region", "eu 1"), 400),
		add("no key", "admin", target("accessKey", " "), 400),
		add("no secret", "admin", target("secretKey", ""), 400),
		add("a target", "admin", target(), 201).tnSave("target", "target.id"),
		add("the same name", "admin", target(), 409),
		add("a small one", "admin", obj{"name": "Alpha", "endpoint": "s3.example.test", "bucket": "abc", "accessKey": "k", "secretKey": "s"}, 201),
		add("one of another tenant", "acme", target(), 201).tnSave("theirs", "target.id"),
		tnGet("list", "admin", at, 200).tnBefore(tnSQL(
			`INSERT INTO k8s_etcd_settings (cluster_id, tenant_id, target_id, schedule_cron, retention, s3_retention, updated_at) SELECT id, 'default', '{{target}}', '0 3 * * *', 5, 7, now() FROM kubernetes_clusters WHERE id = '{{cluster}}'`,
			`INSERT INTO k8s_velero_settings (cluster_id, tenant_id, target_id, status, updated_at) VALUES ('{{cluster}}', 'default', '{{target}}', 'installed', now()), ('c-far', 'default', '{{target}}', 'installed', now())`,
			`UPDATE kubernetes_clusters SET api_server_url = 'https://{{lan}}:1' WHERE id = 'c-far'`)),
		tnGet("another tenant lists", "acme", at, 200),

		test("a viewer tests", "viewer", target()).kbChange(func(s *Step) { s.Status = 403 }),
		test("a wrong target", "admin", target("bucket", "a")).kbChange(func(s *Step) { s.Status = 400 }),
		test("test", "admin", target()),
		test("test without TLS", "admin", target("endpoint", "{{s3 plain}}", "insecure", true, "region", "", "folder", "a b")).kbChange(func(s *Step) { s.Status = 400 }),
		test("test without TLS or folder", "admin", target("endpoint", "{{s3 plain}}", "insecure", true, "region", "", "folder", "")),
		test("test an unknown certificate", "admin", target("skipTlsVerify", false)).tnBut("body.code", "Go says that the certificate is the reason. Node does not know this one and says unreachable."),
		test("test nobody there", "admin", target("endpoint", "{{lan}}:1")),
		test("test a loopback address", "admin", target("endpoint", "127.0.0.1:9000")),
		test("another tenant tests the provider's network", "acme", target()),
		test("another tenant tests a service", "acme", target("endpoint", "postgres:5432")),
		test("test with the stored secret", "admin", target("id", "{{target}}", "secretKey", "")),
		test("test the stored secret elsewhere", "admin", target("id", "{{target}}", "secretKey", "", "endpoint", "evil.example")).kbChange(func(s *Step) { s.Status = 400 }),
		test("test the stored secret of another tenant", "admin", target("id", "{{theirs}}", "secretKey", "")).kbChange(func(s *Step) { s.Status = 404 }),
		test("wrong keys", "admin", target()).tnBefore(kbS3Says(403)),
		test("no bucket", "admin", target()).tnBefore(kbS3Says(404)),
		test("another region", "admin", target()).tnBefore(kbS3Says(301)),
		test("a store that fails", "admin", target()).tnBefore(kbS3Says(500)),

		edit("visitor changes", "", target(), 401),
		edit("a viewer changes", "viewer", target(), 403),
		edit("another tenant changes", "acme", target(), 404),
		edit("nothing", "admin", obj{}, 400),
		edit("another address without the secret", "admin", target("endpoint", "evil.example", "secretKey", ""), 400),
		edit("another tenant changes without the secret", "acme", target("secretKey", ""), 404),
		edit("a name that is taken", "admin", target("name", "Alpha"), 409),
		edit("nothing of Velero is there", "admin", target("secretKey", "", "folder", ""), 200),
		edit("Velero of ProxCenter", "admin", target("secretKey", "new", "accessKey", "k2"), 200).tnBefore(tnBoth(
			tnSQL(`INSERT INTO k8s_velero_settings (cluster_id, tenant_id, target_id, status, updated_at) VALUES ('{{cluster}}', 'default', '{{target}}', 'installed', now())`),
			kbOn(func(k *Kube) { install(k); k.Put(velero, ours) }))).tnBut("kube reads", kbReads, "kube.2", "Go also tells Velero the new place. Node only wrote the keys, so Velero went on in the old bucket."),
		reads(edit("Secrets of someone else", "admin", target(), 200).tnBefore(kbOn(func(k *Kube) {
			k.Put(velero, obj{"data": obj{}})
			k.Put(secret, obj{"data": obj{}})
		}))),
		reads(edit("Velero in a project", "admin", target(), 200).tnBefore(tnBoth(kbOn(func(k *Kube) { k.Put(velero, ours) }), tnSQL(`INSERT INTO k8s_project_namespaces (id, project_id, cluster_id, namespace) VALUES ('pv', 'p-shop', '{{cluster}}', 'velero')`)))),
		edit("the cluster refuses", "admin", target(), 200).tnBefore(tnBoth(kbRefuse("GET "+secret, 403), kbRefuse("GET /apis/apps/v1/namespaces/velero/deployments/velero", 403))),

		tnSend("a viewer deletes", "viewer", "DELETE", one, nil, 403),
		tnSend("delete one in use", "admin", "DELETE", one, nil, 409),
		tnSend("another tenant deletes", "acme", "DELETE", one, nil, 404),
		tnSend("delete", "admin", "DELETE", one, nil, 200).tnBefore(tnSQL(`DELETE FROM k8s_etcd_settings`, `DELETE FROM k8s_velero_settings`)),
		tnSend("delete again", "admin", "DELETE", one, nil, 404),
	)
}

func kbSettings() []Step {
	const audit, access = "/api/v1/k8s/settings/audit", "/api/v1/k8s/settings/pod-access"
	out := kbStage("nobody", "acme", "far")
	for _, one := range []struct{ path, field string }{{audit, "nodeRestrictionProbe"}, {access, "enabled"}} {
		word := strings.TrimPrefix(one.path, "/api/v1/k8s/settings/")
		read := func(name, as string, status int) Step { return tnGet(word+": "+name, as, one.path, status) }
		write := func(name, as string, v any, status int) Step {
			return tnSend(word+": "+name, as, "PUT", one.path, obj{one.field: v}, status)
		}
		out = append(out,
			read("visitor reads", "", 401), read("no rights to read", "nobody", 403), read("a grant on a cluster reads", "far", 403), read("another tenant reads", "acme", 404), read("read", "admin", 200),
			write("visitor writes", "", true, 401), write("no rights to write", "nobody", true, 403), write("a grant on a cluster writes", "far", true, 403), write("another tenant writes", "acme", true, 404),
			write("a text", "admin", "yes", 400), tnRaw(word+": no JSON", "admin", "PUT", one.path, "{", 400),
			write("off", "admin", false, 200), read("read off", "admin", 200), write("on", "admin", true, 200), write("on again", "admin", true, 200), read("read on", "admin", 200),
			read("a token reads", "", 401).kbChange(func(s *Step) {
				if one.path == audit {
					s.Before = tnTokens("reads: k8s:read")
				}
			}).tnWith("reads"),
		)
	}
	return out
}

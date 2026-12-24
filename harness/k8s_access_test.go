package harness

import (
	"encoding/base64"
	"testing"
)

func init() {
	for name, steps := range map[string][]Step{"k8s-user-access": kbUserAccess(), "k8s-relay": kbRelay(), "k8s-relay-off": kbRelayOff()} {
		scenarios[name], licensed[name] = steps, true
	}
	prepared["k8s-relay"] = func(testing.TB) map[string]string { return map[string]string{"APP_URL": "https://pxc.example.test"} }
}

// kbCode lets a user confirm who they are with {{code}}.
func kbCode(user string) func(testing.TB, *Side) {
	return siBefore(protect(user), showCode(firstSecret, 0), query(`DELETE FROM login_throttles`))
}

const (
	kbEnded    = "Node gets the number from the closed orchestrator, which is not there. Go ends the open calls itself and counts them."
	kbIsolated = "Every answer of the relay in Go tells a browser not to keep it or to run anything in it."
)

func kbUserAccess() []Step {
	const base = kbPath + "/{{cluster}}/user-access"
	get := func(name, as string, status int) Step { return tnGet(name, as, base, status) }
	ask := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", base, body, status) }
	set := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PATCH", base+"/settings", body, status)
	}
	limit := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PUT", base+"/limits", body, status)
	}
	del := func(name, as, query string, status int) Step {
		return tnSend(name, as, "DELETE", base+query, nil, status)
	}
	mine := obj{"password": password, "totpCode": "{{code}}"}
	const accounts = "/api/v1/namespaces/proxcenter-users/serviceaccounts"
	return append(kbStage("nobody", "acme", "viewer", "far", "member"),
		get("visitor looks", "", 401),
		get("no rights", "nobody", 403),
		get("a grant on another cluster", "far", 403),
		get("another tenant", "acme", 404),
		get("a member before it is on", "member", 200),
		get("an administrator before it is on", "admin", 200),
		ask("before it is on", "member", mine, 403),

		set("visitor turns it on", "", obj{"enabled": true}, 401),
		set("a viewer turns it on", "viewer", obj{"enabled": true}, 403),
		set("a member turns it on", "member", obj{"enabled": true}, 403),
		set("another tenant turns it on", "acme", obj{"enabled": true}, 404),
		set("nothing to set", "admin", obj{}, 400),
		tnRaw("no JSON to set", "admin", "PATCH", base+"/settings", "{", 400),
		set("a text to turn it on", "admin", obj{"enabled": "yes"}, 400),
		set("no hours", "admin", obj{"ttlHours": 0}, 400),
		set("too many hours", "admin", obj{"ttlHours": 25}, 400),
		set("half an hour", "admin", obj{"ttlHours": 1.5}, 400),
		set("the hours", "admin", obj{"ttlHours": 4}, 200),
		set("on", "admin", obj{"enabled": true}, 200),

		ask("visitor asks", "", mine, 401),
		ask("no rights to ask", "nobody", mine, 403),
		ask("another tenant asks", "acme", mine, 404),
		ask("without a second factor", "member", mine, 403),
		ask("a wrong password", "member", obj{"password": "wrong", "totpCode": "{{code}}"}, 401).tnBefore(kbCode("member")),
		ask("a wrong code", "member", obj{"password": password, "totpCode": "000000"}, 401).tnBefore(kbCode("member")),
		tnRaw("no JSON to ask", "member", "POST", base, "{", 401),
		ask("a member gets an access", "member", mine, 201).tnBefore(kbCode("member")).tnBut("kube reads", kbReads),
		get("a member with an access", "member", 200),
		ask("a second one takes its place", "member", mine, 201).tnBefore(kbCode("member")).tnBut("kube reads", kbReads),
		ask("the namespace is of someone else", "member", mine, 502).tnBefore(tnBoth(kbCode("member"), kbOn(func(k *Kube) {
			k.Put("/api/v1/namespaces/proxcenter-users", obj{"metadata": obj{"labels": obj{}}})
		}))).tnBut("kube reads", kbReads),
		ask("the cluster refuses the account", "viewer", mine, 502).tnBefore(tnBoth(kbCode("viewer"), kbOn(func(k *Kube) {
			k.Put("/api/v1/namespaces/proxcenter-users", obj{"metadata": obj{"labels": obj{"app.kubernetes.io/managed-by": "proxcenter"}}})
			k.Refuse("POST "+accounts, KubeNo{403, "Forbidden", "no"})
		}))).tnBut("kube reads", kbReads),
		ask("a viewer gets an access", "viewer", mine, 201).tnBefore(tnBoth(kbCode("viewer"), kbRefuse("POST "+accounts, 0))).tnBut("kube reads", kbReads),
		get("an administrator sees them", "admin", 200).tnBut(
			"kube", "Node takes the access that failed out of the cluster when someone looks. In Go a read changes nothing there, see docs/security-fixes.md, and the regular check does it.",
			"kube reads", "Follows from the clean-up.", "database", "Follows from the clean-up.", "body.accesses", "Follows from the clean-up."),

		tnGet("visitor reads the limits", "", base+"/limits", 401),
		tnGet("a member reads the limits", "member", base+"/limits", 403),
		tnGet("another tenant reads the limits", "acme", base+"/limits", 404),
		tnGet("the limits", "admin", base+"/limits", 200),
		limit("visitor limits", "", obj{"userId": "viewer", "limit": "read"}, 401),
		limit("a viewer limits", "viewer", obj{"userId": "member", "limit": "none"}, 403),
		limit("no user", "admin", obj{"limit": "read"}, 400),
		limit("an unknown limit", "admin", obj{"userId": "viewer", "limit": "write"}, 400),
		limit("an unknown user", "admin", obj{"userId": "ghost", "limit": "read"}, 404),
		limit("a user of another tenant", "admin", obj{"userId": "acme", "limit": "read"}, 404),
		limit("reading only", "admin", obj{"userId": "viewer", "limit": "read"}, 200),
		tnGet("the limits after one", "admin", base+"/limits", 200),
		limit("nothing at all", "admin", obj{"userId": "viewer", "limit": "none"}, 200).tnBut("kube reads", kbReads),
		ask("a limited user asks", "viewer", mine, 403).tnBefore(kbCode("viewer")),
		limit("no limit", "admin", obj{"userId": "viewer", "limit": nil}, 200),

		del("visitor takes back", "", "", 401),
		del("nothing to take back", "viewer", "", 404),
		ask("a member gets an access again", "member", mine, 201).tnBefore(tnBoth(tnSQL(`DELETE FROM k8s_user_accesses WHERE user_id = 'member'`), kbCode("member"))).tnBut("kube reads", kbReads),
		del("the access of someone else", "viewer", "?user=member", 403),
		del("the cluster is down", "member", "", 200).tnBefore(kbOn(func(k *Kube) { k.Down(true) })),
		del("an administrator takes it back", "admin", "?user=member", 200).tnBefore(kbOn(func(k *Kube) { k.Down(false) })).tnBut("kube reads", kbReads),
		ask("one more access", "member", mine, 201).tnBefore(kbCode("member")).tnBut("kube reads", kbReads),
		set("off takes them all back", "admin", obj{"enabled": false}, 200).tnBut("kube reads", kbReads),
		tnLost("the database is lost", "member", base).tnBut(kbLost...),
	)
}

func kbRelay() []Step {
	const base = kbPath + "/{{cluster}}/relay"
	get := func(name, as string, status int) Step { return tnGet(name, as, base, status) }
	ask := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", base, body, status) }
	set := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PATCH", base+"/settings", body, status)
	}
	del := func(name, as, path string, status int) Step {
		return tnSend(name, as, "DELETE", base+path, nil, status)
	}
	mine := obj{"password": password, "totpCode": "{{code}}"}
	const bindings = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"
	return append(kbStage("nobody", "acme", "viewer", "far", "member"),
		get("visitor looks", "", 401),
		get("no rights", "nobody", 403),
		get("a grant on another cluster", "far", 403),
		get("another tenant", "acme", 404),
		get("a member before it is on", "member", 200),
		ask("before it is on", "member", mine, 403),

		set("visitor turns it on", "", obj{"enabled": true}, 401),
		set("a viewer turns it on", "viewer", obj{"enabled": true}, 403),
		set("another tenant turns it on", "acme", obj{"enabled": true}, 404),
		set("nothing to set", "admin", obj{}, 400),
		set("a text to turn it on", "admin", obj{"enabled": "yes"}, 400),
		set("too many hours", "admin", obj{"ttlHours": 25}, 400),
		set("too many days", "admin", obj{"retentionDays": 366}, 400),
		set("the bindings are refused", "admin", obj{"enabled": true}, 409).tnBefore(kbRefuse("POST "+bindings, 403)),
		set("the cluster is down", "admin", obj{"enabled": true}, 502).tnBefore(kbOn(func(k *Kube) { k.Refuse("POST "+bindings, KubeNo{}); k.Down(true) })),
		set("on", "admin", obj{"enabled": true, "ttlHours": 2, "retentionDays": 30}, 200).tnBefore(kbOn(func(k *Kube) { k.Down(false) })),
		set("on again", "admin", obj{"enabled": true}, 200),

		ask("visitor asks", "", mine, 401),
		ask("no rights to ask", "nobody", mine, 403),
		ask("without a second factor", "member", mine, 403),
		ask("a wrong password", "member", obj{"password": "wrong", "totpCode": "{{code}}"}, 401).tnBefore(kbCode("member")),
		ask("a member gets a token", "member", mine, 201).tnBefore(kbCode("member")),
		get("a member with a token", "member", 200),
		ask("a second one takes its place", "member", mine, 201).tnBefore(kbCode("member")),
		ask("a user who may have none", "viewer", mine, 403).tnBefore(tnBoth(kbCode("viewer"), tnSQL(`INSERT INTO k8s_user_access_limits (id, tenant_id, cluster_id, user_id, "limit", updated_at) VALUES ('l1', 'default', '{{cluster}}', 'viewer', 'none', now())`))),
		ask("with the certificate of ProxCenter", "viewer", mine, 201).tnBefore(siBefore(kbCode("viewer"), tnSQL(`DELETE FROM k8s_user_access_limits`, `UPDATE settings SET value = value || '{"enabled": true}' WHERE key = 'tls'`), func(t testing.TB, s *Side) {
			var pem string
			if err := s.DB.QueryRow(t.Context(), `SELECT cert_pem FROM tls_certificates WHERE is_active AND source = 'self_signed'`).Scan(&pem); err != nil {
				t.Fatal(err)
			}
			s.mask.hide(base64.StdEncoding.EncodeToString([]byte(pem)), "<own certificate in base64>")
		})),
		get("an administrator sees them", "admin", 200).tnBefore(tnSQL(`UPDATE settings SET value = value || '{"enabled": false}' WHERE key = 'tls'`)),

		tnGet("visitor reads the sessions", "", base+"/sessions", 401),
		tnGet("a viewer reads the sessions", "viewer", base+"/sessions", 403),
		tnGet("another tenant reads the sessions", "acme", base+"/sessions", 404),
		tnGet("the sessions", "admin", base+"/sessions", 200).tnBefore(tnSQL(`INSERT INTO k8s_relay_streams (id, instance, token_id, tenant_id, cluster_id, user_id, username, kind, resource, namespace, name, client_ip, started_at, last_seen)
			SELECT 'st1', 'i', id, 'default', cluster_id, user_id, 'u', 'exec', 'pods', 'shop', 'web', '192.0.2.1', timestamp '2026-01-02', now() AT TIME ZONE 'UTC' FROM k8s_relay_tokens WHERE revoked_at IS NULL AND user_id = 'member'
			UNION ALL SELECT 'st2', 'i', id, 'default', cluster_id, user_id, 'u', 'watch', 'pods', 'shop', '', '192.0.2.1', timestamp '2026-01-01', timestamp '2026-01-01' FROM k8s_relay_tokens WHERE revoked_at IS NULL AND user_id = 'member'`,
			`UPDATE k8s_relay_tokens SET calls = 7, client = 'kubectl 1.37.4', last_call_at = '2026-01-02', last_ip = '192.0.2.1', last_used_at = '2026-01-02' WHERE user_id = 'member' AND revoked_at IS NULL`)),
		tnGet("the past sessions, one a page", "admin", base+"/sessions?state=past&page=0&pageSize=1", 200),
		tnGet("a page that is none", "admin", base+"/sessions?page=x&pageSize=-4", 200),
		tnGet("a page past the end", "admin", base+"/sessions?page=9&pageSize=1000", 200),

		del("visitor ends a session", "", "/sessions/{{session}}", 401).kbChange(func(s *Step) { s.Path = base + "/sessions/x" }),
		del("a member ends a session", "member", "/sessions/x", 403),
		del("no such session", "admin", "/sessions/x", 404),
		tnGet("the session of the viewer", "admin", base+"/sessions", 200).tnSave("session", "sessions.0.id"),
		del("a session of another cluster", "admin", "/sessions/s-far", 404).tnBefore(tnSQL(`INSERT INTO k8s_relay_tokens (id, tenant_id, cluster_id, user_id, user_email, token_hash, prefix, expires_at) VALUES ('s-far', 'default', 'c-far', 'viewer', 'v', 'h', 'p', '2100-01-01')`)),
		del("end a session", "admin", "/sessions/{{session}}", 200).tnBut("body.callsEnded", kbEnded, "database.audit_logs.added.0.details.callsEnded", kbEnded),
		del("it has ended", "admin", "/sessions/{{session}}", 409),

		del("visitor takes back", "", "", 401),
		del("nothing to take back", "viewer", "", 404),
		del("the token of someone else", "viewer", "?user=member", 403),
		del("a member takes back", "member", "", 200).tnBut("body.callsEnded", kbEnded, "database.audit_logs.added.0.details.callsEnded", kbEnded),
		ask("a member gets a token again", "member", mine, 201).tnBefore(kbCode("member")),
		del("an administrator takes it back", "admin", "?user=member", 200).tnBut("body.callsEnded", kbEnded, "database.audit_logs.added.0.details.callsEnded", kbEnded),
		ask("one more token", "member", mine, 201).tnBefore(kbCode("member")),
		set("off takes them back", "admin", obj{"enabled": false}, 200).tnBut("kube reads", kbReads),
		tnLost("the database is lost", "member", base).tnBut(kbLost...),
	)
}

// kbRelayOff has what needs no public address: the relay itself, and turning it
// off while the cluster has more registrations.
func kbRelayOff() []Step {
	const set = kbPath + "/{{cluster}}/relay/settings"
	secure := map[string]string{"X-Forwarded-Proto": "https"}
	relay := func(name, path string, status int, header map[string]string) Step {
		return Step{Name: name, Method: "GET", Path: "/k8s-relay/" + path, Header: header, Status: status}
	}
	return append(kbStage("member"),
		tnSend("on", "admin", "PATCH", set, obj{"enabled": true}, 200),
		tnSend("a token needs a public address", "member", "POST", kbPath+"/{{cluster}}/relay", obj{}, 409),
		kbImport("the same cluster again", "two", "two"),
		tnSend("off while the other is on", "admin", "PATCH", set, obj{"enabled": false}, 200).tnBefore(tnSQL(`UPDATE kubernetes_clusters SET relay_enabled = true WHERE id = '{{two}}'`)),
		tnSend("on again", "admin", "PATCH", set, obj{"enabled": true}, 200),
		tnSend("off, and the cluster is down", "admin", "PATCH", set, obj{"enabled": false}, 200).tnBefore(tnBoth(tnSQL(`UPDATE kubernetes_clusters SET relay_enabled = false WHERE id = '{{two}}'`), kbOn(func(k *Kube) { k.Down(true) }))),
		relay("the relay without HTTPS", "{{cluster}}/version", 403, nil).tnBut("headers.Cache-Control", kbIsolated, "headers.Content-Security-Policy", kbIsolated, "headers.X-Content-Type-Options", kbIsolated),
		relay("the relay of no cluster", "/version", 404, secure),
		relay("not the API of Kubernetes", "{{cluster}}/metrics", 404, secure),
		relay("a path that walks away", "{{cluster}}/api/%2e%2e/metrics", 404, secure),
	)
}

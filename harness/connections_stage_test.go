package harness

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The connection scenarios add these users to those of tnStage:
//
//	viewer  provider, may only view connections
//	scoped  provider, holds every permission on {{conn}} alone
//	member  provider, holds every permission on the guests of the pool "apps"
//	mia     holds every permission in the MSP tenant "mia"
var cnPeople = []string{
	`INSERT INTO tenants (id, slug, name, operating_model, enabled, created_at, updated_at) VALUES ('mia', 'mia', 'Mia', 'msp', true, now(), now()), ('shut', 'shut', 'Shut', 'msp', false, now(), now())`,
	`INSERT INTO users (id, tenant_id, email, password, name, role, auth_provider, enabled, created_at, updated_at)
		SELECT v.id, v.tenant, v.id || '@example.test', a.password, v.id, 'viewer', 'credentials', true, now(), now()
		FROM users a, (VALUES ('viewer', 'default'), ('scoped', 'default'), ('member', 'default'), ('mia', 'mia')) v (id, tenant)
		WHERE a.email = 'admin@example.test'`,
	`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT id, tenant_id, true, now() FROM users WHERE id IN ('viewer', 'scoped', 'member', 'mia')`,
	`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r_view', 'View', true, now(), now())`,
	`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_view', id FROM rbac_permissions WHERE name = 'connection.view'`,
	`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES
		('h1', 'viewer', 'r_view', 'global', NULL, 'default', now()), ('h2', 'scoped', 'r_all', 'connection', 'not-yet', 'default', now()),
		('h3', 'member', 'r_all', 'pool', 'apps', 'default', now()), ('h4', 'mia', 'r_all', 'global', NULL, 'mia', now())`,
}

const cnScoped = `UPDATE rbac_user_roles SET scope_target = '{{conn}}' WHERE id = 'h2'`

const (
	cnConns     = "/api/v1/connections"
	cnConn      = cnConns + "/{{conn}}"
	cnCache     = "Node looks for the guests of the caller in its inventory cache, which is empty here. Go asks the cluster."
	cnUnchecked = "Node answers as for a tenant that may not know of this, because it cannot check the tenant. Go says that something failed."
)

func cnStage(users ...string) []Step {
	steps := tnStage(users...)
	steps[1].Before = tnBoth(steps[1].Before, tnSQL(cnPeople...))
	if slices.Contains(users, "scoped") {
		for i, s := range steps {
			if s.Name == "scoped gets a form token" {
				steps[i].Before = tnSQL(cnScoped)
			}
		}
	}
	return steps
}

// cnPVE sets answers of the cluster, as pairs of call and data.
func cnPVE(pairs ...any) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		for i := 0; i < len(pairs); i += 2 {
			s.PVE.Answer(pairs[i].(string), pairs[i+1])
		}
	}
}

func cnPBS(pairs ...any) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		for i := 0; i < len(pairs); i += 2 {
			s.PBS.Answer(pairs[i].(string), pairs[i+1])
		}
	}
}

func cnAll(all ...func(testing.TB, *Side)) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		for _, f := range all {
			f(t, s)
		}
	}
}

func cnBreakPBS(f Fault) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) { s.PBS.Break(f) }
}

// cnAlso marks more intended differences.
func (s Step) cnAlso(pairs ...string) Step {
	old := s.Intended
	s = s.tnBut(pairs...)
	for place, reason := range old {
		s.Intended[place] = reason
	}
	return s
}

const cnXenPassword = "xen-secret"

// cnXen adds a stand-in for an XCP-ng pool and for Xen Orchestra, at {{xen}}.
// A login on {{xen}}/slave is sent to the pool master.
func cnXen(t testing.TB, s *Side) {
	var (
		mu    sync.Mutex
		calls []string
		url   string
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var call struct {
			ID     int
			Method string
			Params list
		}
		_ = json.Unmarshal(body, &call)
		mu.Lock()
		// The id counts all calls of the process.
		calls = append(calls, encode(obj{"method": r.Method, "path": r.URL.RequestURI(), "authorization": r.Header.Get("Authorization"), "accept": r.Header.Get("Accept"), "type": r.Header.Get("Content-Type"), "call": call.Method, "params": call.Params}))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/rest/v0/hosts") {
			switch user, password, _ := r.BasicAuth(); {
			case password != cnXenPassword:
				w.WriteHeader(http.StatusUnauthorized)
			case user == "odd":
				w.WriteHeader(http.StatusTeapot)
			case user == "text":
				_, _ = io.WriteString(w, "<html>")
			default:
				_, _ = io.WriteString(w, `[{"name_label": "xcp1", "address": "10.0.0.1"}]`)
			}
			return
		}
		fault := func(code string, data ...string) {
			_, _ = io.WriteString(w, encode(obj{"jsonrpc": "2.0", "id": call.ID, "error": obj{"code": 1, "message": code, "data": data}}))
		}
		result := func(v any) { _, _ = io.WriteString(w, encode(obj{"jsonrpc": "2.0", "id": call.ID, "result": v})) }
		switch call.Method {
		case "session.login_with_password":
			switch {
			case r.URL.Path == "/slave/jsonrpc":
				fault("HOST_IS_SLAVE", url)
			case r.URL.Path == "/broken/jsonrpc":
				w.WriteHeader(http.StatusBadGateway)
			case call.Params[1] != cnXenPassword:
				w.WriteHeader(http.StatusInternalServerError)
				fault("SESSION_AUTHENTICATION_FAILED", "root")
			default:
				result("OpaqueRef:session")
			}
		case "host.get_all_records":
			if r.URL.Path == "/forbidden/jsonrpc" {
				fault("RBAC_PERMISSION_DENIED", "host.get_all_records")
				return
			}
			result(obj{"OpaqueRef:1": obj{"uuid": "u1", "name_label": "xcp1", "address": "10.0.0.1"}})
		default:
			result("")
		}
	}))
	t.Cleanup(server.Close)
	url = server.URL
	s.AddStandIn("xen", url, func() []string {
		mu.Lock()
		defer mu.Unlock()
		taken := calls
		calls = nil
		return taken
	})
	s.mask.hide(strings.TrimPrefix(url, "https://"), "<xen host>")
}

// cnOldAuthority is the authority of a cluster that was set up again since.
const (
	cnOldPrint     = "B4:B6:28:77:41:D9:12:12:A1:83:C9:0B:C7:9A:9E:D5:45:0A:37:E2:7E:DF:0C:CB:E1:BD:83:A3:2D:9B:BA:BD"
	cnOldAuthority = `-----BEGIN CERTIFICATE-----
MIICIzCCAcigAwIBAgIUEdDgDDYe1zKo/VLt6hT197ogdl4wCgYIKoZIzj0EAwIw
djEfMB0GA1UECgwWUFZFIENsdXN0ZXIgTWFuYWdlciBDQTEtMCsGA1UECwwkMGEx
YjJjM2QtMTExMS0yMjIyLTMzMzMtNDQ0NDU1NTU2NjY2MSQwIgYDVQQDDBtQcm94
bW94IFZpcnR1YWwgRW52aXJvbm1lbnQwIBcNMjYxMjI0MTM0MzQ1WhgPMjEyNjEx
MzAxMzQzNDVaMHYxHzAdBgNVBAoMFlBWRSBDbHVzdGVyIE1hbmFnZXIgQ0ExLTAr
BgNVBAsMJDBhMWIyYzNkLTExMTEtMjIyMi0zMzMzLTQ0NDQ1NTU1NjY2NjEkMCIG
A1UEAwwbUHJveG1veCBWaXJ0dWFsIEVudmlyb25tZW50MFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEUs4Ef4KlMD6utU6Nx6GrCVT8B798mnUz7O7Z3HqFBdY9rNUR
gh+/IuQtXkYJEAJYsnJTbv+bUZeMc+oqZDTkAaMyMDAwHQYDVR0OBBYEFLktf9pb
DyNCYBtDPlMQTXygiSZlMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAw
RgIhAPd2D2fmhTMudsa1m8HY1EM/Mqa62eBZGRE8Vtp8caTgAiEAyNPnNtxq85XT
+f4iOtGrbbCZRcC6QlVQYJJywb2pdQA=
-----END CERTIFICATE-----
`
)

const (
	cnJobs = `INSERT INTO migration_jobs (id, tenant_id, source_connection_id, source_vm_id, source_vm_name, target_connection_id, target_node, target_storage, status, started_at, created_at, updated_at) VALUES
		('j1', 'default', 'x', 'vm-1', 'big', '{{conn}}', 'pve1', 's', 'transferring', now(), now(), now()), ('j2', 'default', '{{conn}}', 'vm-2', NULL, 'x', 'pve1', 's', 'pending', now(), now(), now()), ('j3', 'default', '{{conn}}', 'vm-3', NULL, 'x', 'pve1', 's', 'completed', now(), now(), now())`
	cnProfiles = `INSERT INTO compliance_profiles (id, name, connection_id, created_at, updated_at) VALUES ('p1', 'Hardening', '{{conn}}', now(), now()), ('p2', 'Other', NULL, now(), now())`
	cnWindows  = `INSERT INTO sla_maintenance_windows (id, scope, connection_id, starts_at, ends_at, reason, created_by) VALUES
		('w1', 'connection', '{{conn}}', '2090-02-01', '2090-02-02', 'Later', 'x'), ('w2', 'connection', '{{conn}}', '2020-01-01', '2090-01-01', 'Now', 'x'), ('w3', 'connection', '{{conn}}', '2020-01-01', '2020-01-02', 'Past', 'x')`
)

// cnOdd adds a server at {{odd}} that gives any status and body, which the
// stand-in for Proxmox cannot. answers is "METHOD /path" to status and body, with
// "#name" after it for a form that begins with the storage of that name. What is
// not named gets 404. It lists a node.
func cnOdd(answers map[string]cnAnswer) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		var (
			mu    sync.Mutex
			calls []string
		)
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			path := strings.TrimPrefix(r.URL.Path, "/api2/json")
			mu.Lock()
			calls = append(calls, encode(obj{"method": r.Method, "path": path, "query": r.URL.Query(), "authorization": r.Header.Get("Authorization"), "body": string(body)}))
			mu.Unlock()
			a, ok := answers[r.Method+" "+path+"?"+r.URL.RawQuery]
			if form, _, _ := strings.Cut(string(body), "&"); !ok && strings.HasPrefix(form, "storage=") {
				a, ok = answers[r.Method+" "+path+"#"+strings.TrimPrefix(form, "storage=")]
			}
			if !ok {
				a, ok = answers[r.Method+" "+path]
			}
			switch {
			case ok:
			case path == "/version":
				a = cnAnswer{200, `{"data": {"version": "8.0.4"}}`, ""}
			case path == "/nodes":
				a = cnAnswer{200, `{"data": [{"node": "pve1", "status": "online"}]}`, ""}
			default:
				a = cnAnswer{404, "Path '" + path + "' not found.", ""}
			}
			if a.kind == "" {
				a.kind = "application/json;charset=UTF-8"
			}
			w.Header().Set("Content-Type", a.kind)
			w.WriteHeader(a.status)
			_, _ = io.WriteString(w, a.body)
		}))
		t.Cleanup(server.Close)
		s.AddStandIn("odd", server.URL, func() []string {
			mu.Lock()
			defer mu.Unlock()
			taken := calls
			calls = nil
			slices.Sort(taken)
			return taken
		})
		s.mask.hide(strings.TrimPrefix(server.URL, "https://"), "<odd host>")
		s.mask.hide("&port="+s.PBS.URL[strings.LastIndex(s.PBS.URL, ":")+1:], "&port=<pbs port>")
	}
}

type cnAnswer struct {
	status     int
	body, kind string
}

// cnAddOdd adds the server of cnOdd as the connection {{oddly}}.
func cnAddOdd(answers map[string]cnAnswer) Step {
	return tnSend("add an odd cluster", "admin", "POST", cnConns, obj{"name": "odd", "baseUrl": "{{odd}}", "insecureTLS": true, "apiToken": PVEToken}, 201).tnSave("oddly", "data.id").tnBefore(cnOdd(answers))
}

// cnRefused are the callers who may not read a path of the cluster. The rights
// of the last one are checked with those of a tenant that has none there.
func cnRefused(what, method, path string, body any) []Step {
	return []Step{
		tnSend(what+" as a visitor", "", method, path, body, 401),
		tnSend(what+" without the permission", "nobody", method, path, body, 403),
		tnSend(what+" with a grant on another connection", "elsewhere", method, path, body, 403),
	}
}

func cnJoin(parts ...any) []Step {
	var out []Step
	for _, p := range parts {
		switch p := p.(type) {
		case Step:
			out = append(out, p)
		case []Step:
			out = append(out, p...)
		}
	}
	return out
}

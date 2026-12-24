package harness

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func init() {
	scenarios["cluster"] = clCluster()
	scenarios["cluster-notifications"] = clNotifications()
	scenarios["cluster-nextid"] = clNextID()
	scenarios["cluster-mapping"] = clMapping()
}

const clConn = "/api/v1/connections/{{conn}}"

const (
	clOnlyFound = "Node takes every failure for a missing entry, or finds the text 404 in the path. Go looks at what Proxmox answered."
	clShown     = "The answer can show credentials in HTTP headers. Go writes down who asked. See the general rules of docs/security-fixes.md."
	clSecret    = "The body can hold credentials under names the audit log does not recognize, such as HTTP headers. Go leaves it out of the row."
)

// clFront stands before the stand-in Proxmox server, which cannot refuse a
// single call. It passes everything on, and then words the refusals itself.
type clFront struct {
	pve     *PVE
	mu      sync.Mutex
	refused map[string]clRefusal
}

type clRefusal struct {
	status int
	text   string
}

func (f *clFront) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	no, refused := f.refused[r.Method+" "+strings.TrimPrefix(r.URL.Path, "/api2/json")]
	f.mu.Unlock()
	if !refused {
		f.pve.ServeHTTP(w, r)
		return
	}
	f.pve.ServeHTTP(httptest.NewRecorder(), r) // to log the call
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(no.status)
	_, _ = fmt.Fprintf(w, `{"data":null,"message":%q}`, no.text)
}

var clFronts sync.Map // *Side to *clFront

func clStart(t testing.TB, s *Side) {
	f := &clFront{pve: s.PVE, refused: map[string]clRefusal{}}
	server := httptest.NewTLSServer(f)
	t.Cleanup(func() { server.Close(); clFronts.Delete(s) })
	clFronts.Store(s, f)
	s.AddStandIn("front", server.URL, func() []string { return nil })
	s.mask.hide(strings.TrimPrefix(server.URL, "https://"), "<front host>")
}

// clRefuse makes Proxmox refuse a call. Status 0 lets it answer again.
func clRefuse(call string, status int, text string) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		v, _ := clFronts.Load(s)
		f := v.(*clFront)
		f.mu.Lock()
		defer f.mu.Unlock()
		if status == 0 {
			delete(f.refused, call)
			return
		}
		f.refused[call] = clRefusal{status, text}
	}
}

// clAnswers sets several answers, as pairs of call and data.
func clAnswers(pairs ...any) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		for i := 0; i < len(pairs); i += 2 {
			s.PVE.Answer(pairs[i].(string), pairs[i+1])
		}
	}
}

func clAll(each ...func(testing.TB, *Side)) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		for _, f := range each {
			f(t, s)
		}
	}
}

// clPeople are more users than tnStage has:
//
//	viewer  holds the reading permissions on {{conn}}
//	keeper  holds the backup job permissions on the storage "local", and may back up guest 100
//	pooler  may see the guests of the pool "apps"
//	msp     holds everything in the MSP tenant "mast", which owns no connection
var clPeople = []string{
	`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('mast', 'mast', 'Mast', 'msp', now(), now())`,
	`INSERT INTO users (id, tenant_id, email, password, name, role, auth_provider, enabled, created_at, updated_at)
		SELECT v.id, v.tenant, v.id || '@example.test', a.password, v.id, 'viewer', 'credentials', true, now(), now()
		FROM users a, (VALUES ('viewer', 'default'), ('keeper', 'default'), ('pooler', 'default'), ('msp', 'mast')) v (id, tenant) WHERE a.email = 'admin@example.test'`,
	`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT id, tenant_id, true, now() FROM users WHERE id IN ('viewer', 'keeper', 'pooler', 'msp')`,
	`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r_view', 'Views', true, now(), now()), ('r_jobs', 'Jobs', true, now(), now()), ('r_backup', 'Backs up', true, now(), now()), ('r_guests', 'Guests', true, now(), now())`,
	`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_view', id FROM rbac_permissions WHERE name IN ('connection.view', 'node.view', 'vm.view', 'backup.job.view')`,
	`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_jobs', id FROM rbac_permissions WHERE name LIKE 'backup.job.%'`,
	`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_backup', id FROM rbac_permissions WHERE name = 'vm.backup'`,
	`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_guests', id FROM rbac_permissions WHERE name = 'vm.view'`,
	`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES
		('h1', 'viewer', 'r_view', 'connection', '{{conn}}', 'default', now()),
		('h2', 'keeper', 'r_jobs', 'storage', '{{conn}}:local', 'default', now()),
		('h3', 'keeper', 'r_backup', 'vm', '{{conn}}:pve1:qemu:100', 'default', now()),
		('h4', 'pooler', 'r_guests', 'pool', 'apps', 'default', now()),
		('h5', 'msp', 'r_all', 'global', NULL, 'mast', now())`,
}

// clStage is tnStage with Proxmox behind a clFront, and with clPeople.
func clStage(users ...string) []Step {
	var known, mine []string
	for _, u := range users {
		if strings.Contains(" viewer keeper pooler msp ", " "+u+" ") {
			mine = append(mine, u)
		} else {
			known = append(known, u)
		}
	}
	steps := tnStage(known...)
	for i := range steps {
		if steps[i].Name == "add a connection" {
			steps[i].Before = clStart
			steps[i].JSON = obj{"name": "lab", "type": "pve", "baseUrl": "{{front}}", "insecureTLS": true, "apiToken": PVEToken}
		}
	}
	for i, u := range mine {
		in := signIn(u, u+"@example.test")
		if i == 0 {
			in[0].Before = tnSQL(clPeople...)
		}
		steps = append(steps, in...)
	}
	return steps
}

// clRefused is the callers every route of a cluster turns away. The IaaS tenant
// gets status iaas.
func clRefused(what, method, path string, body any, iaas int) []Step {
	return []Step{
		tnSend(what+" as a visitor", "", method, path, body, 401),
		tnSend(what+" without the permission", "nobody", method, path, body, 403),
		tnSend(what+" with a grant on another connection", "elsewhere", method, path, body, 403),
		tnSend(what+" as a tenant with a vDC", "acme", method, path, body, iaas),
	}
}

func clSteps(parts ...any) []Step {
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

const clUnknown = "/api/v1/connections/nope"

func clCluster() []Step {
	const path, config, options = clConn + "/cluster", clConn + "/cluster/config", clConn + "/cluster/options"
	status := func(cpu float64, used int) obj {
		return obj{"cpu": cpu, "uptime": 864000, "pveversion": "pve-manager/9.1.2", "kversion": "Linux 6.17", "memory": obj{"used": used, "total": 68719476736},
			"rootfs": obj{"used": 10737418240, "total": 107374182400}, "cpuinfo": obj{"model": "Example CPU", "cores": 8, "sockets": 2, "cpus": 32}}
	}
	network := list{obj{"iface": "vmbr0", "type": "bridge", "address": "10.0.0.1", "netmask": "16", "gateway": "10.0.0.254", "active": 1}, obj{"iface": "eno1", "type": "eth", "active": 1},
		obj{"iface": "bond0", "type": "bond", "address": "10.9.0.1", "cidr": "10.9.0.1/24", "active": 1, "comments": "storage"}, obj{"iface": "eno9", "type": "eth", "address": "10.8.0.1"}, obj{"iface": "ovs", "type": "OVSBridge", "address": "10.7.0.1", "active": 1}}
	create := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", config, body, status)
	}
	put := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PUT", options, body, status)
	}
	return clSteps(clStage("nobody", "elsewhere", "acme", "viewer", "msp"),
		tnGet("a cluster that says little", "admin", path, 200).tnBefore(tnSQL(tnAcmeVDC...)),
		tnGet("a cluster", "viewer", path, 200).tnBefore(clAnswers("GET /nodes/pve1/status", status(0.1234, 17179869184), "GET /nodes/pve2/status", status(0.5, 1073741824),
			"GET /cluster/ceph/status", obj{"health": obj{"status": "HEALTH_WARN"}},
			"GET /cluster/status", list{obj{"type": "cluster", "name": "lab", "quorate": 1, "nodes": 2}, obj{"type": "quorum", "quorate": 1, "votes": 2, "expected_votes": 3}})),
		tnGet("a cluster without guests in its list", "admin", path, 200).tnBefore(clAnswers("GET /cluster/resources", list{}, "GET /nodes", list{pveNode("pve1"), obj{"node": "pve2", "status": "offline"}, obj{"status": "unknown"}},
			"GET /nodes/pve1/qemu", list{obj{"vmid": 100, "status": "running"}, obj{"vmid": 101, "status": "stopped", "template": 1}}, "GET /nodes/pve1/lxc", list{obj{"vmid": 200, "status": "stopped"}}, "GET /cluster/status", list{})),
		tnGet("a cluster that is off", "admin", path, 200).tnBefore(clAnswers("GET /nodes", list{obj{"node": "pve2", "status": "offline"}})),
		tnGet("an unknown cluster", "admin", clUnknown+"/cluster", 500),
		tnGet("a cluster of another tenant", "msp", path, 500),
		clRefused("a cluster", "GET", path, nil, 404),

		tnGet("the configuration", "admin", config, 200).tnBefore(clAnswers("GET /nodes", list{pveNode("pve1"), pveNode("pve2")}, "GET /nodes/pve1/network", network, "GET /nodes/pve2/network", list{obj{"iface": "ens1", "address": "10.5.0.2"}},
			"GET /cluster/status", list{obj{"type": "cluster", "id": "cluster", "name": "lab", "nodes": 2, "quorate": 1, "version": 3}, node("pve1", 1, 1), node("pve2", 2, 0)},
			"GET /cluster/resources", list{obj{"type": "node", "node": "pve2", "hastate": "maintenance"}, obj{"type": "node", "node": "pve1"}},
			"GET /cluster/config/nodes", list{obj{"node": "pve1", "quorum_votes": "1", "ring0_addr": "10.1.0.1", "ring1_addr": "10.2.0.1", "pve_fp": "AA:11"}, obj{"name": "pve2", "quorum_votes": "x"}, obj{}},
			"GET /cluster/config/join", obj{"preferred_node": "pve1", "config_digest": "d1", "totem": obj{"cluster_name": "lab", "interface": obj{"0": obj{"linknumber": "0"}}},
				"nodelist": list{obj{"name": "pve2", "pve_addr": "10.0.0.2"}, obj{"name": "pve1", "pve_addr": "10.0.0.1", "pve_fp": "AA:22", "ring0_addr": "10.1.0.1", "ring1_addr": "10.2.0.1"}}})),
		tnGet("the configuration for someone who may only look", "viewer", config, 200).tnBut("body.data.joinInfo", "Joining a cluster needs connection.manage. See docs/security-fixes.md.", "proxmox", "Follows from the missing join details."),
		tnGet("join details without a list of nodes", "admin", config, 200).tnBefore(clAnswers("GET /cluster/config/join", obj{"fingerprint": "FF:00"})),
		tnGet("join details without addresses", "admin", config, 200).tnBefore(clAnswers("GET /cluster/config/join", obj{"nodelist": list{obj{"name": "pve1"}}}, "GET /nodes/pve1/network", nil)),
		tnGet("no join details", "admin", config, 200).tnBefore(clRefuse("GET /cluster/config/join", 500, "not allowed")),
		tnGet("the configuration of a single node", "admin", config, 200).tnBefore(clAnswers("GET /cluster/status", list{node("pve1", 1, 1)}, "GET /nodes", list{})),
		tnGet("the configuration of an unknown cluster", "admin", clUnknown+"/cluster/config", 500),
		clRefused("the configuration", "GET", config, nil, 404),
		create("make a cluster", "admin", obj{"action": "create", "clusterName": "lab", "links": list{obj{"linkNumber": 0, "address": "10.1.0.1"}, obj{"linkNumber": 1, "address": "10.2.0.1"}}}, 200).
			tnBefore(clAnswers("POST /cluster/config", "UPID:pve1:00000001:00000002:65000000:clustercreate:lab:root@pam:")),
		create("make a cluster without a name", "admin", obj{"action": "create"}, 400),
		create("join a cluster", "admin", obj{"action": "join", "joinInfo": obj{"hostname": "10.0.0.1", "fingerprint": "AA:22", "information": "e30="}, "password": "root-password", "links": list{obj{"linkNumber": 0, "address": "10.1.0.3"}}}, 200).
			tnBefore(clAnswers("POST /cluster/config/join", "UPID:pve1:00000001:00000002:65000000:clusterjoin::root@pam:")),
		create("join a cluster with a text", "admin", obj{"action": "join", "joinInfo": "e30=", "password": "root-password"}, 200),
		create("join a cluster without details", "admin", obj{"action": "join", "password": "x"}, 400),
		create("join a cluster without a password", "admin", obj{"action": "join", "joinInfo": "e30="}, 400),
		create("neither make nor join", "admin", obj{"action": "leave"}, 400),
		tnRaw("make a cluster with no JSON", "admin", "POST", config, "{", 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		create("Proxmox refuses to make a cluster", "admin", obj{"action": "create", "clusterName": "lab"}, 500).tnBefore(clRefuse("POST /cluster/config", 500, "cluster config exists")),
		create("make a cluster as someone who may only look", "viewer", obj{"action": "create", "clusterName": "lab"}, 403),
		clRefused("make a cluster", "POST", config, obj{"action": "create", "clusterName": "lab"}, 404),

		tnGet("the options", "viewer", options, 200).tnBefore(clAnswers("GET /cluster/options", obj{"description": "Lab", "tag-style": obj{"shape": "full"}, "email_from": "x@example.test"}, "PUT /cluster/options", nil)),
		tnGet("the options for a tenant with a vDC", "acme", options, 200),
		put("change the options", "admin", obj{"description": "", "max_workers": 4, "ha": nil, "tag-style": "shape=full", "unknown": "x", "delete": "keyboard,console"}, 200),
		put("change no option", "admin", obj{"unknown": "x"}, 400),
		put("change the options as someone who may only look", "viewer", obj{"description": "x"}, 403),
		clRefused("change the options", "PUT", options, obj{"description": "x"}, 404),
		clRefused("the options", "GET", options, nil, 200),
	)
}

func clNotifications() []Step {
	const server, endpoint = clConn + "/cluster/metrics/server", clConn + "/cluster/notifications/endpoints"
	const matcher, targets = clConn + "/cluster/notifications/matchers", clConn + "/cluster/notifications/targets"
	hidden := func(s Step) Step { return s.tnBut("database.audit_logs.added.0.details.request", clSecret) }
	shown := func(steps ...Step) []Step {
		for i := range steps {
			steps[i] = steps[i].tnBut("database.audit_logs", clShown)
		}
		return steps
	}
	send := func(name, method, path string, body any, status int) Step {
		return tnSend(name, "admin", method, path, body, status)
	}
	few := func(what, method, path string, body any) []Step { // the refusals, told apart by who is refused
		return clRefused(what, method, path, body, 404)[1:]
	}
	look := func(name, method, path string, body any) Step { return tnSend(name, "viewer", method, path, body, 403) }
	return clSteps(clStage("nobody", "elsewhere", "acme", "viewer"),
		tnGet("metric servers that are no list", "viewer", server, 200).tnBefore(clAll(tnSQL(tnAcmeVDC...), clAnswers("GET /cluster/metrics/server", nil, "GET /cluster/metrics/server/otel", obj{"id": "otel", "otel-headers": "Authorization=x"},
			"POST /cluster/metrics/server/graphite 1", nil, "PUT /cluster/metrics/server/otel", nil, "DELETE /cluster/metrics/server/otel", nil,
			"GET /cluster/notifications/endpoints", list{obj{"name": "smtp"}, "gotify", obj{"type": "webhook"}, obj{}}, "GET /cluster/notifications/endpoints/smtp", list{obj{"name": "mail", "type": "x"}}, "GET /cluster/notifications/endpoints/gotify", nil,
			"GET /cluster/notifications/endpoints/smtp/mail", obj{"name": "mail", "server": "mx"}, "POST /cluster/notifications/endpoints/smtp", nil, "PUT /cluster/notifications/endpoints/smtp/mail", nil, "DELETE /cluster/notifications/endpoints/smtp/mail", nil,
			"GET /cluster/notifications/matchers", list{obj{"name": "default"}}, "GET /cluster/notifications/matchers/default", nil, "POST /cluster/notifications/matchers", nil, "PUT /cluster/notifications/matchers/default", nil, "DELETE /cluster/notifications/matchers/default", nil))),
		shown(tnGet("a metric server as someone who may only look", "viewer", server+"/otel", 403)),
		shown(tnGet("a metric server", "admin", server+"/otel", 200)),
		shown(tnGet("an unknown metric server", "admin", server+"/nope", 500)),
		clRefused("a metric server", "GET", server+"/otel", nil, 404)[:1],
		shown(clRefused("a metric server", "GET", server+"/otel", nil, 404)[1:]...),
		clRefused("metric servers", "GET", server, nil, 404)[1:],
		hidden(send("add a metric server", "POST", server, obj{"serverId": "graphite 1", "type": "graphite", "port": 2003, "disable": false, "verify-certificate": true, "path": "", "mtu": nil, "tags": list{"a", nil, 2}, "otel-headers": "Authorization=x"}, 200)),
		hidden(send("add a metric server without an id", "POST", server, obj{"type": "graphite"}, 400)),
		hidden(send("Proxmox refuses a metric server", "POST", server, obj{"serverId": "other"}, 500)),
		hidden(send("change a metric server", "PUT", server+"/otel", obj{"id": "x", "serverId": "y", "delete": "path", "port": 4318, "disable": true, "server": ""}, 200)),
		send("delete a metric server", "DELETE", server+"/otel", nil, 200),
		look("add a metric server as someone who may only look", "POST", server, obj{"serverId": "x"}).tnBut("database.audit_logs.added.0.details.request", clSecret),
		tnSend("add a metric server as a tenant with a vDC", "acme", "POST", server, obj{"serverId": "x"}, 404).tnBut("database.audit_logs.added.0.details.request", clSecret),
		tnSend("change a metric server as a tenant with a vDC", "acme", "PUT", server+"/otel", obj{"port": 1}, 404).tnBut("database.audit_logs.added.0.details.request", clSecret),
		few("delete a metric server", "DELETE", server+"/otel", nil),

		tnGet("notification targets", "viewer", targets, 200),
		clRefused("notification targets", "GET", targets, nil, 404)[1:],
		tnGet("an endpoint", "viewer", endpoint+"/smtp/mail", 200),
		clRefused("an endpoint", "GET", endpoint+"/smtp/mail", nil, 404)[2:],
		hidden(send("add an endpoint", "POST", endpoint+"/smtp/ignored", obj{"name": "mail", "password": "hush", "mailto": list{"a@example.test", "b@example.test"}, "disable": false, "comment": "", "port": nil, "extra": obj{"a": 1}}, 200)),
		hidden(send("change an endpoint", "PUT", endpoint+"/smtp/mail", obj{"server": "mx2"}, 200)),
		hidden(send("change an unknown endpoint", "PUT", endpoint+"/smtp/nope", obj{"server": "mx2"}, 500)),
		send("delete an endpoint", "DELETE", endpoint+"/smtp/mail", nil, 200),
		look("add an endpoint as someone who may only look", "POST", endpoint+"/smtp/x", obj{"name": "x"}).tnBut("database.audit_logs.added.0.details.request", clSecret),
		tnSend("change an endpoint as a tenant with a vDC", "acme", "PUT", endpoint+"/smtp/mail", obj{"server": "x"}, 404).tnBut("database.audit_logs.added.0.details.request", clSecret),
		few("delete an endpoint", "DELETE", endpoint+"/smtp/mail", nil),

		tnGet("matchers", "viewer", matcher, 200),
		tnGet("a matcher that says nothing", "viewer", matcher+"/default", 200),
		clRefused("matchers", "GET", matcher, nil, 404)[2:],
		send("add a matcher", "POST", matcher, obj{"name": "night", "target": "mail", "comment": nil}, 200),
		send("add a matcher below another", "POST", matcher+"/ignored", obj{"name": "night"}, 200),
		tnRaw("add a matcher with null", "admin", "POST", matcher, "null", 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		send("change a matcher", "PUT", matcher+"/default", obj{"mode": "all"}, 200),
		send("delete a matcher", "DELETE", matcher+"/default", nil, 200),
		look("change a matcher as someone who may only look", "PUT", matcher+"/default", obj{"mode": "all"}),
		few("add a matcher", "POST", matcher, obj{"name": "x"}),
		few("delete a matcher", "DELETE", matcher+"/default", nil),
		tnGet("Proxmox is down", "admin", matcher, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
	)
}

func clNextID() []Step {
	const path = clConn + "/cluster/nextid"
	return clSteps(clStage("nobody", "elsewhere", "acme", "viewer", "msp"),
		tnGet("the next id", "viewer", path, 200).tnBefore(clAll(tnSQL(tnAcmeVDC...), clAnswers("GET /cluster/nextid", "101"))),
		tnGet("a free id", "viewer", path+"?vmid=101", 200),
		tnGet("a free id in another spelling", "admin", path+"?vmid=0x65", 200),
		tnGet("a taken id", "admin", path+"?vmid=100", 200).tnBefore(clRefuse("GET /cluster/nextid", 400, "VM 100 already exists")),
		tnGet("an id that is too low", "admin", path+"?vmid=99", 200),
		tnGet("an id that is no whole number", "admin", path+"?vmid=100.5", 200),
		tnGet("an id that is no number", "admin", path+"?vmid=abc", 200),
		tnGet("an id of nothing", "admin", path+"?vmid=", 500),
		tnGet("the next id without a range", "acme", path, 200).tnBefore(clRefuse("GET /cluster/nextid", 0, "")),
		tnGet("the next id in a range", "acme", path, 200).tnBefore(tnSQL(`UPDATE tenants SET vmid_range_start = 100, vmid_range_end = 102 WHERE id = 'acme'`)),
		tnGet("the next id after an offer", "acme", path, 200),
		tnGet("no id left in the range", "acme", path, 409),
		tnGet("a taken id in the range", "acme", path+"?vmid=100", 200),
		tnGet("a free id in the range", "acme", path+"?vmid=101", 200),
		tnGet("an id outside the range", "acme", path+"?vmid=200", 200),
		tnGet("an id that is none in the range", "acme", path+"?vmid=x", 200),
		tnGet("the provider asks for a tenant", "admin", path+"?targetVdcId=v-acme&vmid=101", 200),
		tnGet("the provider asks for an unknown vDC", "admin", path+"?targetVdcId=nope", 404),
		tnGet("the provider asks for a vDC elsewhere", "admin", path+"?targetVdcId=v-two", 400).tnBefore(tnSQL(tnSecondConnection,
			`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-two', 'acme', 'c-two', 'Second', 'second', 'two')`)),
		tnGet("a tenant asks for a vDC", "acme", path+"?targetVdcId=v-acme", 403),
		tnGet("someone without the settings asks for a vDC", "viewer", path+"?targetVdcId=v-acme", 403),
		tnGet("an unknown connection", "admin", clUnknown+"/cluster/nextid", 500),
		tnGet("a connection of another tenant", "msp", path, 500),
		clRefused("the next id", "GET", path, nil, 200)[:3],
		tnGet("Proxmox is down", "viewer", path+"?vmid=101", 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("Proxmox is down for a range", "acme", path, 503),
	)
}

func clMapping() []Step {
	const path = clConn + "/cluster/mapping"
	const reads = "Node also reads the guests that have cards, and keeps what it read for a minute. Go asks each time, only for what it needs."
	pci := func(id, class, vendor, device, name string) obj {
		return obj{"id": id, "class": class, "vendor": vendor, "device": device, "vendor_name": "Vendor", "device_name": name, "iommugroup": 5}
	}
	return clSteps(clStage("nobody", "elsewhere", "acme", "other", "viewer", "pooler"),
		tnGet("USB mappings", "viewer", path+"/usb", 200).tnBefore(clAll(tnSQL(tnAcmeVDC...), tnSQL(`DELETE FROM vdc_nodes WHERE id = 'vn2'`), clAnswers(
			"GET /cluster/mapping/usb", list{obj{"id": "stick", "description": "Key", "map": list{"node=pve1,id=1234:5678", "node=pve2,id=1234:5678"}}, obj{"id": "far", "map": list{"node=pve2,id=1:2"}}},
			"GET /cluster/mapping/pci", list{obj{"id": "gpu", "map": list{"node=pve1,path=0000:01:00.0,id=10de:2204"}}, obj{"id": "nic", "map": list{"node=pve1,path=0000:02:00.0", "node=pve2,path=0000:02:00.0"}, "checks": list{}}, obj{"id": "far", "map": list{"node=pve2,path=0000:01:00"}}},
			"GET /nodes/pve1/hardware/pci", list{pci("0000:01:00.0", "0x030000", "0x10de", "0x2204", "Card"), pci("0000:02:00.0", "0x020000", "0x8086", "0x1572", "Network")},
			"GET /nodes/pve2/hardware/pci", list{pci("0000:02:00.0", "0x020000", "0x8086", "0x1572", "Network")}))),
		tnGet("PCI mappings on a node", "admin", path+"/pci?node=pve1", 200),
		tnGet("mappings of an unknown kind", "admin", path+"/gpu", 400),
		tnGet("USB mappings for a tenant with a vDC", "acme", path+"/usb", 200),
		tnGet("USB mappings on a node of the vDC", "acme", path+"/usb?node=pve1", 200),
		tnGet("USB mappings on another node", "acme", path+"/usb?node=pve2", 404),
		tnGet("PCI mappings for a tenant with a vDC", "acme", path+"/pci", 200).tnBut("proxmox", reads),
		tnGet("mappings for another tenant", "other", path+"/usb", 502),
		tnGet("mappings for someone who sees a guest", "pooler", path+"/usb", 200).tnBefore(clWarm).tnBut("proxmox", "Go asks the cluster which guests the user sees. Node looks in its inventory cache, and refuses while that is empty."),
		clRefused("mappings", "GET", path+"/usb", nil, 200)[:3],
		tnGet("mappings of an unknown connection", "admin", clUnknown+"/cluster/mapping/usb", 502),
		tnGet("Proxmox is down", "admin", path+"/usb", 502).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
	)
}

// clWarm fills the inventory cache of Node.
func clWarm(t testing.TB, s *Side) {
	res, err := s.client("admin").Get(s.URL + "/api/v1/inventory")
	if err != nil {
		t.Error(err)
		return
	}
	_ = res.Body.Close()
}

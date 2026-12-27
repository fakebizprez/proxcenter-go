package server

import (
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/mcp"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

// backupServer stands in for a Proxmox Backup Server with three backups.
func backupServer(t *testing.T) string {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := any([]any{})
		switch {
		case strings.HasSuffix(r.URL.Path, "/admin/datastore"):
			answer = []any{map[string]any{"store": "main"}}
		case strings.HasSuffix(r.URL.Path, "/snapshots"):
			answer = []any{map[string]any{"backup-type": "vm", "backup-id": "100", "backup-time": 1765756800, "size": 5},
				map[string]any{"backup-type": "vm", "backup-id": "101", "backup-time": 1765756700, "size": 5}, map[string]any{"backup-type": "vm", "backup-id": "102", "backup-time": 1765756600, "size": 5}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": answer})
	}))
	t.Cleanup(s.Close)
	return s.URL
}

// TestEveryToolHasItsRoute asks for every tool of AI agents on the whole server.
// Those that read are used once, so that the row of each fits its route.
func TestEveryToolHasItsRoute(t *testing.T) {
	env := map[string]string{"APP_SECRET": "unit-secret", "NEXTAUTH_SECRET": "unit-secret", "PROXCENTER_DATA_DIR": t.TempDir()}
	db := pgtest.New(t)
	s, err := New(Config{Getenv: func(k string) string { return env[k] }}, db, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Run(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	k := s.Kit()
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(k.Answer))
	t.Cleanup(server.Close)

	part := regexp.MustCompile(`\{[^}]+\}`)
	scopes := map[string]bool{}
	for name, e := range mcp.Routes() {
		r := httptest.NewRequest(e.Method, part.ReplaceAllString(e.Path, "x"), nil)
		w := httptest.NewRecorder()
		if k.Answer(w, r); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %s %s answers %d to somebody who is not signed in, so it is not there", name, e.Method, e.Path, w.Code)
		}
		for _, id := range e.Scopes {
			scopes[id] = true
		}
	}

	one := lab.New(t, "a", nil)
	one.Put(100, lab.Guest{Kind: "qemu", Status: "stopped", Config: map[string]any{"name": "web", "digest": "d", "memory": "512", "cores": 1.0, "scsi0": "disks:vm-100-disk-0,size=4G"}})
	kube := k8stest.New(t)
	kube.Put(t, "/api/v1/namespaces/shop/pods/web", `{"spec":{},"status":{"phase":"Running"}}`, "/api/v1/namespaces/shop/events/e", `{"type":"Warning","reason":"BackOff","message":"it stops"}`)
	kube.Register(t, k, "k1")
	apitest.Connect(t, k, "c1", one.URL, lab.Token)
	apitest.Exec(t, k,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('root', 'root@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('root', 'default', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('root', 'root', 'role_super_admin', 'global', 'default', now())`,
		`INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") SELECT 'pbs', 'pbs', 'pbs', '`+backupServer(t)+`', true, "apiTokenEnc", now() FROM "Connection" WHERE id = 'c1'`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, updated_at) VALUES ('v', 'default', 'c1', 'V', 'v', 'p', now())`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n', 'v', 'a')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('net', 'v', 'net', 'Net', 1)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s', 'net', '10.0.0.0/28', '10.0.0.1')`,
		`INSERT INTO balancers (id, vdc_id, network_id, public_ip_id, name, size, machines, listeners, state, created_at, updated_at) VALUES ('b', 'v', 'net', 'ip', 'web', 'small', 1, '[]', 'serving', now(), now())`,
		`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, taken_at, busy) VALUES ('ip', '203.0.113.10', 'p', 'Main', 'v', 'V', 'default', 'Provider', 'BC:24:11:00:00:01', now(), true)`,
		`INSERT INTO deployments (id, tenant_id, connection_id, node, vmid, config, status, created_at, updated_at) VALUES ('d', 'default', 'c1', 'a', 100, '{}', 'completed', now(), now())`,
		`INSERT INTO databases (id, vdc_id, tenant_id, platform_id, cluster_id, namespace, name, object, image, size, vcpus, memory_mb, storage_gb, storage_class, instances, created_at)
			VALUES ('db', 'v', 'default', 'p', 'k1', 'pxc-db-x', 'shop', 'db-x', 'x', 'small', 1, 2048, 20, 'fast', 1, now())`)
	dns := dnstest.New(t)
	made := func(method, path, body string) string {
		t.Helper()
		var out struct{ ID string }
		if w := apitest.Ask(t, k, "root", method, "/api/v1"+path, body); w.Code >= 300 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return out.ID
	}
	names := made("POST", "/admin/dns-servers", `{"name":"Main","apiUrl":"`+dns.URL+`","apiKey":"`+dns.Key+`","nameServers":["ns1.provider.com"],"soa":{"contact":"hostmaster@provider.com"},"parents":["cust.net"],"reverseZones":["113.0.203.in-addr.arpa"]}`)
	dns.Put("113.0.203.in-addr.arpa", "")
	made("PUT", "/admin/dns-servers/"+names+"/grants/v", `{"most":1,"parents":["cust.net"]}`)
	zone := made("POST", "/vdcs/v/dns/zones", `{"name":"shop.cust.net"}`)
	token, secret, err := k.Tokens.Create(t.Context(), "default", apitoken.Request{Name: "agent", Scopes: slices.Sorted(maps.Keys(scopes)),
		Connections: principal.Connections{All: true}, RateLimit: 1000, WriteRateLimit: 1000}, "root", "")
	if err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, `INSERT INTO api_token_mcp (token_id, changes, ask) VALUES ('`+token.ID+`', true, 'dangerous')`)
	a, err := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "1"}, nil).Connect(t.Context(),
		&sdk.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: bearer(secret)}, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	list, err := a.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	offered := map[string]*sdk.Tool{}
	for _, tool := range list.Tools {
		offered[tool.Name] = tool
	}
	for name := range mcp.Routes() {
		if offered[name] == nil {
			t.Errorf("%s is not offered to a token with every scope: its route does not take the key", name)
		}
	}

	use := func(tool string, args map[string]any) (string, map[string]any) {
		t.Helper()
		r, err := a.CallTool(t.Context(), &sdk.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		text := r.Content[0].(*sdk.TextContent).Text
		var answer map[string]any
		_ = json.Unmarshal([]byte(text[max(strings.Index(text, "{"), 0):]), &answer)
		if r.IsError || answer == nil {
			t.Errorf("%s: %.500s", tool, text)
		}
		return text, answer
	}
	guest := map[string]any{"guest": "c1:qemu:a:100"}
	_, started := use("start_guest", guest)
	upid, _ := started["data"].(string)
	args := map[string]map[string]any{
		"get_guest": guest, "get_guest_status": guest, "get_guest_notes": guest, "list_snapshots": guest, "list_guest_tasks": guest, "get_guest_firewall": guest, "get_guest_walls": guest,
		"get_deployment": {"deployment": "d"}, "get_free_guest_number": {"connection": "c1"},
		"get_costs": {"vdc": "v"}, "list_public_ips": {"vdc": "v"}, "list_balancers": {"vdc": "v"}, "get_balancer": {"vdc": "v", "balancer": "b"}, "list_vdc_networks": {"vdc": "v"}, "list_network_addresses": {"vdc": "v", "network": "net"},
		"list_dns_zones": {"vdc": "v"}, "list_dns_records": {"vdc": "v", "zone": zone}, "get_reverse_name": {"vdc": "v", "address": "203.0.113.10"}, "list_databases": {"vdc": "v"}, "get_database": {"vdc": "v", "database": "db"},
		"list_backups": {"server": "pbs"}, "list_backup_jobs": {"connection": "c1"}, "get_task": {"connection": "c1", "node": "a", "task": upid},
		"get_kubernetes_cluster": {"cluster": "k1"}, "list_kubernetes_objects": {"cluster": "k1", "kind": "pod"}, "list_kubernetes_events": {"cluster": "k1"},
	}
	filled := []string{"list_guests", "list_guest_tasks", "list_vdcs", "list_vdc_networks", "list_balancers", "get_inventory", "list_storage", "list_backups", "list_kubernetes_clusters", "list_kubernetes_objects", "list_kubernetes_events", "list_tenants", "list_images", "list_dns_zones", "list_dns_records", "list_databases"}
	for name, e := range mcp.Routes() {
		if e.Method != http.MethodGet {
			continue
		}
		text, answer := use(name, args[name])
		properties, _ := offered[name].InputSchema.(map[string]any)["properties"].(map[string]any)
		if _, isList := properties["limit"]; isList != (answer["total"] != nil) || slices.Contains(filled, name) && answer["total"] == 0.0 {
			t.Errorf("%s: its list is not where the row says: %.500s", name, text)
		}
	}
	// The route of the backups cuts the list itself.
	text, second := use("list_backups", map[string]any{"server": "pbs", "start": 1, "limit": 1})
	if second["total"] != 3.0 || second["next"] != 2.0 || !strings.Contains(text, `"backupId":"101"`) || strings.Contains(text, `"backupId":"100"`) || strings.Contains(text, `"backupId":"102"`) || strings.Contains(text, "pagination") {
		t.Errorf("the second backup: %s", text)
	}
	if text, _ := use("get_inventory", nil); strings.Contains(text, `"guests"`) {
		t.Errorf("get_inventory has the guests: %s", text)
	}
}

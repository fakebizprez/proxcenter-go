package portal_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal"
	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// everyPage has a line for each page of the portal, with its status for the
// Tenant Admin, the Tenant Operator, the Tenant Viewer, somebody whose role holds
// for the virtual datacenter Production only, and the admin of another tenant. Each
// new page adds a line, and TestEveryPageEveryRole fails without one.
var everyPage = []struct {
	path   string
	status [5]int
}{
	{"/portal", [5]int{200, 200, 200, 200, 200}},
	{"/portal/account", [5]int{200, 200, 200, 200, 200}},
	{"/portal/account/name", [5]int{200, 200, 200, 200, 200}},
	{"/portal/account/password", [5]int{200, 200, 200, 200, 200}},
	{"/portal/account/second-factor", [5]int{200, 200, 200, 200, 200}},
	{"/portal/account/second-factor/codes", [5]int{200, 200, 200, 200, 200}},
	{"/portal/account/second-factor/off", [5]int{200, 200, 200, 200, 200}},
	{"/portal/tenants", [5]int{200, 200, 200, 200, 200}},
	{"/portal/vdc", [5]int{200, 200, 200, 200, 200}}, // it leads to the first page

	{"/portal/machines", [5]int{200, 200, 200, 200, 200}},
	{web, [5]int{200, 200, 200, 200, 404}},
	{"/portal/machines/lab/lxc/102", [5]int{200, 200, 200, 200, 404}},
	{"/portal/machines/lab/qemu/200", [5]int{404, 404, 404, 404, 200}}, // the one of the other tenant
	{"/portal/machines/far/qemu/110", [5]int{200, 200, 200, 404, 404}}, // in the other virtual datacenter
	{"/portal/machines/racks/qemu/100", [5]int{404, 404, 404, 404, 404}},
	{"/portal/machines/lab/lxc/100", [5]int{404, 404, 404, 404, 404}},
	{"/portal/machines/lab/other/100", [5]int{404, 404, 404, 404, 404}},
	{"/portal/machines/lab/qemu/999", [5]int{404, 404, 404, 404, 404}},
	{web + "/screen", [5]int{200, 200, 200, 200, 404}},
	{picture, [5]int{404, 404, 404, 404, 404}},        // the stand-in makes none
	{web + "/start", [5]int{200, 200, 200, 200, 404}}, // it leads to the machine
	{web + "/stop", [5]int{200, 200, 403, 200, 404}},
	{web + "/reset", [5]int{200, 200, 403, 200, 404}},
	{web + "/size", [5]int{200, 200, 403, 200, 404}},
	{web + "/disks/new", [5]int{200, 200, 403, 200, 404}},
	{web + "/disks/scsi0/grow", [5]int{200, 200, 403, 200, 404}},
	{web + "/disks/scsi0/off", [5]int{200, 200, 403, 200, 404}},
	{web + "/disks/scsi0/delete", [5]int{200, 200, 403, 200, 404}},
	{web + "/cards/new", [5]int{200, 200, 403, 200, 404}},
	{web + "/cards/net0", [5]int{200, 200, 403, 200, 404}},
	{web + "/cards/net0/delete", [5]int{200, 200, 403, 200, 404}},
	{web + "/notes", [5]int{200, 200, 403, 200, 404}},
	{web + "/snapshots/new", [5]int{200, 200, 403, 200, 404}},
	{web + "/snapshots/before", [5]int{200, 200, 403, 200, 404}},
	{web + "/snapshots/before/back", [5]int{200, 200, 403, 200, 404}},
	{web + "/snapshots/before/delete", [5]int{200, 200, 403, 200, 404}},
	{web + "/backups/new", [5]int{200, 403, 403, 403, 404}}, // it asks for the right on the host
	{old, [5]int{200, 403, 403, 403, 404}},                  // as these do
	{old + "/new", [5]int{200, 403, 403, 403, 404}},
	{old + "/replace", [5]int{200, 403, 403, 403, 404}},
	{web + "/copy", [5]int{200, 403, 403, 403, 404}}, // and this on the cluster, for a number
	{web + "/delete", [5]int{200, 403, 403, 200, 404}},
	{web + "/firewall", [5]int{200, 403, 403, 200, 404}},
	{web + "/firewall/rules/new", [5]int{200, 403, 403, 200, 404}},
	{web + "/firewall/rules/0", [5]int{200, 403, 403, 200, 404}},
	{web + "/firewall/rules/0/up", [5]int{200, 403, 403, 200, 404}}, // it leads to the rule
	{web + "/firewall/rules/0/delete", [5]int{200, 403, 403, 200, 404}},
	{"/portal/machines/walls", [5]int{200, 200, 200, 200, 200}},
	{web + "/walls/hold", [5]int{200, 403, 403, 200, 404}},
	{web + "/walls/extra", [5]int{200, 403, 403, 200, 404}},
	{web + "/walls/outbound", [5]int{200, 403, 403, 200, 404}},
	{web + "/walls/open", [5]int{200, 403, 403, 200, 404}},

	{publicIPs, [5]int{200, 200, 200, 200, 200}},
	{ours + "/new", [5]int{200, 403, 403, 200, 404}},
	{ours + "/for/qemu/100", [5]int{200, 403, 403, 200, 404}},
	{ours + "/for/qemu/200", [5]int{404, 403, 403, 404, 404}},
	{anAddress, [5]int{200, 200, 200, 200, 404}},
	{anAddress + "/note", [5]int{200, 403, 403, 200, 404}},
	{anAddress + "/open", [5]int{200, 403, 403, 200, 404}},
	{anAddress + "/machine", [5]int{200, 403, 403, 200, 404}},
	{anAddress + "/machine/qemu/100", [5]int{200, 403, 403, 200, 404}},
	{anAddress + "/machine/qemu/200", [5]int{404, 403, 403, 404, 404}},
	{anAddress + "/off", [5]int{200, 403, 403, 200, 404}},
	{anAddress + "/give-back", [5]int{200, 403, 403, 200, 404}},
	{ours + "/theirs", [5]int{404, 404, 404, 404, 404}},
	{"/portal/reverse-names/production/mine", [5]int{200, 403, 403, 200, 404}},
	{"/portal/reverse-names/production/mine/delete", [5]int{200, 403, 403, 200, 404}},
	{"/portal/reverse-names/production/theirs", [5]int{404, 404, 404, 404, 404}},
	{"/portal/reverse-names/beta/theirs", [5]int{404, 404, 404, 404, 200}},
	{publicIPs + "/beta/theirs", [5]int{404, 404, 404, 404, 200}},
	{publicIPs + "/beta/theirs/machine/qemu/100", [5]int{404, 404, 404, 404, 404}},

	{costs, [5]int{200, 200, 200, 200, 200}},
	{costs + "/production/file", [5]int{200, 200, 200, 200, 404}},
	{costs + "/production/budget", [5]int{200, 403, 403, 200, 404}},
	{costs + "/production/budget/off", [5]int{200, 403, 403, 200, 404}}, // it leads to the budget
	{costs + "/staging/file", [5]int{200, 200, 200, 404, 404}},
	{costs + "/staging/budget", [5]int{200, 403, 403, 404, 404}},

	{people, [5]int{200, 403, 403, 403, 200}}, // a role for one virtual datacenter has no rights about the tenant
	{people + "/roles/role_tenant_viewer", [5]int{200, 403, 403, 403, 200}},
	{people + "/roles/nothing", [5]int{404, 403, 403, 403, 404}},
	{people + "/invites", [5]int{200, 403, 403, 403, 200}},
	{people + "/invites/new", [5]int{200, 403, 403, 403, 200}},
	{people + "/invites/nothing/again", [5]int{404, 403, 403, 403, 404}},
	{people + "/invites/nothing/revoke", [5]int{404, 403, 403, 403, 404}},
	{people + "/members/root", [5]int{404, 403, 403, 403, 404}}, // of the provider
	{aViewer, [5]int{200, 403, 403, 403, 404}},
	{aViewer + "/roles/new", [5]int{200, 403, 403, 403, 404}},
	{aViewer + "/roles/viewer%2Facme%2Frole_tenant_viewer%2Fglobal%2F/delete", [5]int{200, 403, 403, 403, 404}},
	{aViewer + "/roles/nothing/delete", [5]int{404, 403, 403, 403, 404}},
	{aViewer + "/sign-out", [5]int{200, 403, 403, 403, 404}},
	{aViewer + "/password", [5]int{200, 403, 403, 403, 404}},
	{aViewer + "/off", [5]int{200, 403, 403, 403, 404}},
	{aViewer + "/on", [5]int{200, 403, 403, 403, 404}}, // it leads to the person
	{aViewer + "/delete", [5]int{200, 403, 403, 403, 404}},
	{aViewer + "/second-factor/ask", [5]int{403, 403, 403, 403, 404}}, // for a super admin of the provider only
	{aViewer + "/second-factor/off", [5]int{403, 403, 403, 403, 404}},

	{"/portal/machines/new", [5]int{200, 403, 403, 403, 200}}, // it asks for the right on the cluster
	{"/portal/machines/new/production/image", [5]int{200, 403, 403, 403, 404}},
	{"/portal/machines/new/production/blueprint", [5]int{200, 403, 403, 403, 404}},
	{"/portal/machines/new/production/blank", [5]int{403, 403, 403, 403, 404}}, // the provider allows none
	{"/portal/machines/new/beta/image", [5]int{404, 404, 404, 404, 200}},
	{"/portal/machines/new/made/nothing", [5]int{404, 404, 404, 404, 404}},

	// A role in one virtual datacenter does not reach the routes for networks and jobs,
	// nor the Backup Servers.
	{"/portal/networks", [5]int{200, 200, 200, 403, 200}},
	{"/portal/networks/production/new", [5]int{200, 403, 403, 403, 404}},
	{"/portal/networks/production/front", [5]int{200, 200, 200, 403, 404}},
	{"/portal/networks/production/front/change", [5]int{200, 403, 403, 403, 404}},
	{"/portal/networks/production/front/places", [5]int{200, 403, 403, 403, 404}}, // it leads to the network, which is in one place
	{"/portal/networks/production/front/delete", [5]int{200, 403, 403, 403, 404}},
	{"/portal/networks/production/hidden", [5]int{404, 404, 404, 403, 404}},
	{"/portal/networks/beta/hidden", [5]int{404, 404, 404, 404, 200}},
	{balancers, [5]int{200, 200, 200, 200, 200}},
	{newOne, [5]int{200, 403, 403, 200, 404}},
	{aBalancer, [5]int{200, 200, 200, 200, 404}},
	{balancers + "/production/balancers/theirs", [5]int{404, 404, 404, 404, 404}},
	{aBalancer + "/name", [5]int{200, 403, 403, 200, 404}},
	{aBalancer + "/ports/new", [5]int{200, 403, 403, 200, 404}},
	{aBalancer + "/ports/door", [5]int{200, 403, 403, 200, 404}},
	{aBalancer + "/ports/door/delete", [5]int{200, 403, 403, 200, 404}},
	{aBalancer + "/ports/nothing", [5]int{404, 403, 403, 404, 404}},
	{aBalancer + "/renew", [5]int{200, 403, 403, 200, 404}},
	{aBalancer + "/delete", [5]int{200, 403, 403, 200, 404}},
	{papers, [5]int{200, 200, 200, 200, 404}},
	{papers + "/new", [5]int{200, 403, 403, 200, 404}},
	{papers + "/paper", [5]int{200, 403, 403, 200, 404}},
	{papers + "/paper/delete", [5]int{200, 403, 403, 200, 404}},
	{papers + "/theirs", [5]int{404, 403, 403, 404, 404}},
	{"/portal/dns", [5]int{200, 200, 200, 200, 200}},
	{"/portal/dns/production/new", [5]int{200, 403, 403, 200, 404}},
	{shop, [5]int{200, 200, 200, 200, 404}},
	{shop + "/file", [5]int{200, 200, 200, 200, 404}},
	{shop + "/delete", [5]int{200, 403, 403, 200, 404}},
	{shop + "/records/new", [5]int{200, 403, 403, 200, 404}},
	{shop + "/records/A/www", [5]int{200, 403, 403, 200, 404}},
	{shop + "/records/A/www/delete", [5]int{200, 403, 403, 200, 404}},
	{shop + "/records/A/api", [5]int{403, 403, 403, 403, 404}}, // it follows an address
	{shop + "/records/A/api/let-go", [5]int{200, 403, 403, 200, 404}},
	{shop + "/follow", [5]int{200, 403, 403, 200, 404}},
	{"/portal/dns/production/theirs", [5]int{404, 404, 404, 404, 404}},
	{"/portal/dns/beta/theirs", [5]int{404, 404, 404, 404, 200}},
	{"/portal/databases", [5]int{200, 200, 200, 200, 200}},
	{"/portal/databases/production/new", [5]int{200, 403, 403, 200, 404}},
	{stock, [5]int{200, 200, 200, 200, 404}},
	{stock + "/certificate", [5]int{200, 200, 200, 200, 404}},
	{stock + "/password/new", [5]int{200, 403, 403, 200, 404}},
	{stock + "/access", [5]int{200, 403, 403, 200, 404}},
	{stock + "/size", [5]int{200, 403, 403, 200, 404}},
	{stock + "/storage", [5]int{200, 403, 403, 200, 404}},
	{stock + "/instances", [5]int{200, 403, 403, 200, 404}},
	{stock + "/update", [5]int{200, 403, 403, 200, 404}},
	{stock + "/backups", [5]int{503, 503, 503, 503, 404}},        // only the cluster knows them, and it is away
	{stock + "/backups/delete", [5]int{200, 403, 403, 200, 404}}, // it leads to the database, while that is there
	{stock + "/restore", [5]int{503, 403, 403, 503, 404}},
	{stock + "/delete", [5]int{200, 403, 403, 200, 404}},
	{"/portal/databases/production/theirs", [5]int{404, 404, 404, 404, 404}},
	{"/portal/databases/beta/theirs", [5]int{404, 404, 404, 404, 200}},
	{"/portal/backups", [5]int{200, 200, 200, 200, 200}},
	{"/portal/backups/production/jobs/new", [5]int{200, 403, 403, 403, 404}},
	{"/portal/backups/production/jobs/nightly", [5]int{200, 403, 403, 403, 404}},
	{"/portal/backups/production/jobs/nightly/change", [5]int{200, 403, 403, 403, 404}},
	{"/portal/backups/production/jobs/nightly/delete", [5]int{200, 403, 403, 403, 404}},
	{"/portal/backups/production/jobs/theirs", [5]int{404, 403, 403, 403, 404}},
	{stored + "vm/100", [5]int{200, 200, 200, 403, 404}},
	{stored + "vm/200", [5]int{404, 404, 404, 403, 404}},
	{stored + "main%2Fproduction%2Fvm%2F100%2F1790000000/delete", [5]int{200, 403, 403, 403, 404}},

	{"/portal/activity", [5]int{200, 200, 200, 200, 200}},
	{"/portal/activity/audit", [5]int{200, 403, 403, 403, 200}},
	{"/portal/access-keys", [5]int{200, 403, 403, 403, 200}}, // both tenants may have them, see below
	{"/portal/access-keys/tokens/new", [5]int{200, 403, 403, 403, 200}},
	{"/portal/access-keys/tokens/deploy", [5]int{200, 403, 403, 403, 404}},
	{"/portal/access-keys/tokens/deploy/renew", [5]int{200, 403, 403, 403, 404}},
	{"/portal/access-keys/tokens/deploy/delete", [5]int{200, 403, 403, 403, 404}},
	{"/portal/access-keys/accounts/new", [5]int{200, 403, 403, 403, 200}},
	{"/portal/access-keys/accounts/bot", [5]int{200, 403, 403, 403, 404}},
	{"/portal/access-keys/accounts/bot/change", [5]int{200, 403, 403, 403, 404}},
	{"/portal/access-keys/accounts/bot/roles", [5]int{200, 403, 403, 403, 404}},
	{"/portal/access-keys/accounts/bot/delete", [5]int{200, 403, 403, 403, 404}},
}

// web is the page of web-01, old that of a backup of it, and picture its screen.
// Pages about what is on the Backup Server begin with stored. shop is the page of a
// domain, and stock that of a database.
const (
	stock   = "/portal/databases/production/stock"
	shop    = "/portal/dns/production/shop"
	stored  = "/portal/backups/production/stored/backups/"
	web     = "/portal/machines/lab/qemu/100"
	old     = web + "/backups/main%2Fproduction%2Fvm%2F100%2F1790000000"
	picture = web + "/screen/picture"
)

// aBalancer is the page of a load balancer, aViewer the one about the Tenant Viewer, and
// anAddress that of a public address.
const (
	aBalancer = balancers + "/production/balancers/shop"
	aViewer   = people + "/members/viewer"
	anAddress = ours + "/mine"
)

func TestEveryPageEveryRole(t *testing.T) {
	missing, mux := map[string]bool{}, http.NewServeMux()
	for _, at := range portal.Pages() {
		if !strings.HasPrefix(at, "/portal/test-") { // see areas_test.go
			missing[at] = true
			mux.HandleFunc(at, http.NotFound)
		}
	}
	for _, page := range everyPage {
		_, at := mux.Handler(httptest.NewRequest("GET", page.path, nil))
		delete(missing, at)
	}
	for at := range missing {
		t.Errorf("%s has no line in everyPage", at)
	}

	s := portaltest.New(t)
	s.Lab.Change(100, func(g *lab.Guest) { g.Snapshots = []lab.Snapshot{{Name: "before", Time: 1790000000, Config: g.Config}} })
	s.Vaults[portaltest.Production].Add(lab.Archive{Kind: "qemu", VMID: 100, Time: 1790000000, Config: s.Lab.Guest(100).Config})
	s.Lab.Backups(map[string]any{"id": "nightly", "enabled": 1, "schedule": "02:00", "storage": "vault-production", "pool": portaltest.Production},
		map[string]any{"id": "theirs", "enabled": 1, "schedule": "03:00", "storage": "vault-beta", "pool": portaltest.Beta, "comment": "secret-01"})
	selfService(s, "acme", "beta")
	names := openDNS(s)
	names.lets(portaltest.Production, 5)
	names.lets(portaltest.Beta, 5)
	names.has(portaltest.Production, "shop", "shop.cust.net", records("www.shop.cust.net", "A", "203.0.113.10"), records("api.shop.cust.net", "A", "203.0.113.10"))
	names.Put("113.0.203.in-addr.arpa", "", records("10.113.0.203.in-addr.arpa", "PTR", "www.shop.cust.net."))
	s.Exec(`UPDATE dns_servers SET reverse_zones = '{113.0.203.in-addr.arpa}'`,
		`INSERT INTO dns_links (id, server_id, zone_id, reverse_zone, vdc_id, name, type, kind, target, content, ttl, seen, asked, done, created_at) VALUES ('api', '`+names.id+`', 'shop', '', 'production', 'api.shop.cust.net', 'A', 'public-ip', 'mine', '', 3600, 'x', 1, 1, now()),
			('ptr', '`+names.id+`', NULL, '113.0.203.in-addr.arpa', 'production', '10.113.0.203.in-addr.arpa', 'PTR', 'public-ip', 'mine', 'www.shop.cust.net.', 3600, 'x', 1, 1, now())`)
	names.has(portaltest.Beta, "theirs", "secret-01.cust.net")
	// Their cluster does not answer. With one that does, this test would be skipped on every
	// computer without a private address, see k8stest.
	token, err := s.Kit.Keys.Encrypt("x")
	if err != nil {
		t.Fatal(err)
	}
	s.Exec(`INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at) VALUES ('kube-of-provider', 'default', 'kube-of-provider', 'https://127.0.0.1:1', '`+token+`', 'token', now())`,
		`INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, access_key, secret_key_enc, updated_at) VALUES ('bucket-of-provider', 'default', 'bucket-of-provider', 'x', 'x', 'x', 'x', now())`,
		`INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, updated_by, updated_at) VALUES ('d', 'default', 'kube-of-provider', 'databases', 'installed', '{}', 'root', now())`,
		`INSERT INTO database_platforms (id, cluster_id, name, storage_class, target_id, versions, instances, days, keep_days, lets_networks, created_at, updated_at) VALUES ('main', 'kube-of-provider', 'Main', 'x', 'bucket-of-provider', '{18}', '{1,3}', 7, 14, true, now(), now())`,
		`INSERT INTO database_sizes VALUES ('main', 'small', 1, 2048)`, `INSERT INTO database_grants VALUES ('main', 'production', 5, 40, 100000, 1000), ('main', 'beta', 5, 40, 100000, 1000)`,
		`INSERT INTO databases (id, vdc_id, tenant_id, platform_id, cluster_id, namespace, name, object, image, size, vcpus, memory_mb, storage_gb, storage_class, instances, address, ca, created_at, ready_at) VALUES
			('stock', 'production', 'acme', 'main', 'kube-of-provider', 'pxc-db-a', 'stock', 'db-a', 'x/postgresql:18.6-x', 'small', 1, 2048, 20, 'x', 1, '10.60.0.1', 'x', now(), now()),
			('theirs', 'beta', 'beta', 'main', 'kube-of-provider', 'pxc-db-b', 'secret-02', 'db-b', 'x/postgresql:18.7-x', 'small', 1, 2048, 20, 'x', 1, '10.60.0.2', 'x', now(), now())`)
	s.Exec(`INSERT INTO users (id, tenant_id, email, name, role, auth_provider, service_account, enabled, created_at, updated_at) VALUES ('bot', 'acme', 'bot@service-account.invalid', 'bot', 'viewer', 'service_account', true, true, now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('bot', 'acme', true, now())`,
		`INSERT INTO api_tokens (id, tenant_id, name, token_hash, token_prefix, service_account_id, scopes, updated_at) VALUES ('deploy', 'acme', 'deploy', 'x', 'pxc_x', 'bot', '["vms:read"]', now())`)
	ruled(s)
	offersBalancers(s)
	for _, one := range [][3]string{{"shop", "production", "front"}, {"theirs", "beta", "hidden"}} {
		s.Exec(fmt.Sprintf(`INSERT INTO balancers (id, vdc_id, network_id, public_ip_id, name, size, machines, listeners, state, served_at, created_at, updated_at) VALUES ('%s', '%s', '%s', 'ip-%[1]s', '%[1]s', 'small', 1,
				'[{"id": "door", "port": 443, "protocol": "https", "certificates": ["paper"], "sources": ["0.0.0.0/0"], "idleSeconds": 60, "method": "roundrobin", "check": {"type": "tcp", "every": 5, "fall": 3, "rise": 2}, "targets": [], "next": 1}]', 'serving', now(), now(), now())`, one[0], one[1], one[2]),
			fmt.Sprintf(`INSERT INTO balancer_certificates (id, vdc_id, name, chain, key_enc, names, ends_at, created_at, updated_at) VALUES ('%s', '%s', 'secret-01', '', '', '{x.test}', now(), now(), now())`, map[string]string{"shop": "paper", "theirs": "theirs"}[one[0]], one[1]))
	}
	s.Exec(`INSERT INTO public_ip_grants (pool_id, vdc_id, most, created_at, updated_at) VALUES ('main', 'beta', 4, now(), now())`,
		`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, taken_at, busy, note) VALUES ('mine', '203.0.113.10', 'main', 'Main', 'production', 'Production', 'acme', 'Acme GmbH', 'BC:24:11:00:0A:01', now(), true, ''),
			('theirs', '203.0.113.11', 'main', 'Main', 'beta', 'Secret plans', 'beta', 'Beta AG', 'BC:24:11:00:0A:02', now(), true, 'for secret-01')`)
	showsCosts(s, "acme", thisMonth(), "")
	showsCosts(s, "beta", thisMonth(), "")
	for i, who := range []string{portaltest.Admin, portaltest.Operator, portaltest.Viewer, portaltest.OneVDC, portaltest.Neighbor} {
		s.Run(who, func(s *portaltest.Stage) {
			b := s.As(who)
			for _, page := range everyPage {
				got := b.Open(page.path).Is(page.status[i])
				if page.status[i] == 404 && (page.path != picture || who == portaltest.Neighbor) {
					got.Lacks("web-01", "secret-01", "test-01")
				}
				if strings.HasPrefix(page.path, people) && page.status[i] != 200 {
					got.Lacks("Last sign-in", "Tenant Viewer")
				}
				got.Lacks("pve1", "far1") // the hosts are nobody's business here
			}
		})
	}
	s.Run("who may see nothing", func(s *portaltest.Stage) {
		s.Person("norole", "acme", "")
		for _, who := range []string{"norole", portaltest.Owner, portaltest.Provider} {
			b := s.As(who)
			for _, page := range everyPage {
				got := b.Open(page.path).Lacks("web-01", "secret-01", "secret-02", "test-01")
				area, _, _ := strings.Cut(strings.TrimPrefix(page.path, "/portal/"), "/")
				hidden := slices.Contains([]string{"machines", "networks", "public-ips", "reverse-names", "balancers", "dns", "databases", "backups", "costs"}, area) || area == "people" && who != portaltest.Owner
				if hidden && got.Status == 200 && got.Address != "/portal" {
					s.Errorf("%s sees %s", who, got)
				}
			}
		}
	})
}

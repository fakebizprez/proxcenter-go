package portal_test

import (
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
	{"/portal/dns", [5]int{200, 200, 200, 200, 200}},
	{"/portal/dns/production/new", [5]int{200, 403, 403, 200, 404}},
	{shop, [5]int{200, 200, 200, 200, 404}},
	{shop + "/file", [5]int{200, 200, 200, 200, 404}},
	{shop + "/delete", [5]int{200, 403, 403, 200, 404}},
	{shop + "/records/new", [5]int{200, 403, 403, 200, 404}},
	{shop + "/records/A/www", [5]int{200, 403, 403, 200, 404}},
	{shop + "/records/A/www/delete", [5]int{200, 403, 403, 200, 404}},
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
	{stock + "/update", [5]int{200, 403, 403, 200, 404}}, // it leads to the database, which has the newest
	{stock + "/backups", [5]int{200, 200, 200, 200, 404}},
	{stock + "/backups/delete", [5]int{200, 403, 403, 200, 404}}, // and so does this, while it is there
	{stock + "/restore", [5]int{200, 403, 403, 200, 404}},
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

// aViewer is the page about the Tenant Viewer.
const aViewer = people + "/members/viewer"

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
	names.has(portaltest.Production, "shop", "shop.cust.net", records("www.shop.cust.net", "A", "203.0.113.10"))
	names.has(portaltest.Beta, "theirs", "secret-01.cust.net")
	store := openDatabases(s)
	store.lets(portaltest.Production, 5)
	store.lets(portaltest.Beta, 5)
	store.made(s.As(portaltest.Admin), portaltest.Production, "stock")
	store.made(s.As(portaltest.Neighbor), portaltest.Beta, "secret-02")
	// The server chooses the ids of these.
	real := strings.NewReplacer("/databases/production/stock", "/databases/production/"+store.row("stock", "id"), "/databases/production/theirs", "/databases/production/"+store.row("secret-02", "id"),
		"/databases/beta/theirs", "/databases/beta/"+store.row("secret-02", "id")).Replace
	s.Exec(`INSERT INTO users (id, tenant_id, email, name, role, auth_provider, service_account, enabled, created_at, updated_at) VALUES ('bot', 'acme', 'bot@service-account.invalid', 'bot', 'viewer', 'service_account', true, true, now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('bot', 'acme', true, now())`,
		`INSERT INTO api_tokens (id, tenant_id, name, token_hash, token_prefix, service_account_id, scopes, updated_at) VALUES ('deploy', 'acme', 'deploy', 'x', 'pxc_x', 'bot', '["vms:read"]', now())`)
	ruled(s)
	showsCosts(s, "acme", thisMonth(), "")
	showsCosts(s, "beta", thisMonth(), "")
	for i, who := range []string{portaltest.Admin, portaltest.Operator, portaltest.Viewer, portaltest.OneVDC, portaltest.Neighbor} {
		s.Run(who, func(s *portaltest.Stage) {
			b := s.As(who)
			for _, page := range everyPage {
				got := b.Open(real(page.path)).Is(page.status[i])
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
				got := b.Open(real(page.path)).Lacks("web-01", "secret-01", "secret-02", "test-01")
				area, _, _ := strings.Cut(strings.TrimPrefix(page.path, "/portal/"), "/")
				hidden := slices.Contains([]string{"machines", "networks", "dns", "databases", "backups", "costs"}, area) || area == "people" && who != portaltest.Owner
				if hidden && got.Status == 200 && got.Address != "/portal" {
					s.Errorf("%s sees %s", who, got)
				}
			}
		}
	})
}

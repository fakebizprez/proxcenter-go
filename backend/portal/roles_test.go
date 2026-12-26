package portal_test

import (
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
)

// everyPage has a line for each page of the portal, with its status for the
// Tenant Admin, the Tenant Operator, the Tenant Viewer, somebody whose role holds
// for the virtual datacenter Production only, and the admin of another tenant. Each
// new page adds a line.
var everyPage = []struct {
	path   string
	status [5]int
}{
	{"/portal", [5]int{200, 200, 200, 200, 200}},
	{"/portal/account", [5]int{200, 200, 200, 200, 200}},
	{"/portal/account/name", [5]int{200, 200, 200, 200, 200}},
	{"/portal/account/password", [5]int{200, 200, 200, 200, 200}},
	{"/portal/account/second-factor", [5]int{200, 200, 200, 200, 200}},
	{"/portal/tenants", [5]int{200, 200, 200, 200, 200}},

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
	{web + "/backups/new", [5]int{200, 403, 403, 403, 404}}, // it asks for the right on the host
	{web + "/copy", [5]int{200, 403, 403, 403, 404}},        // and this on the cluster, for a number
	{web + "/delete", [5]int{200, 403, 403, 200, 404}},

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
}

// aViewer is the page about the Tenant Viewer.
const aViewer = people + "/members/viewer"

// web is the page of web-01.
const web = "/portal/machines/lab/qemu/100"

func TestEveryPageEveryRole(t *testing.T) {
	s := portaltest.New(t)
	showsCosts(s, "acme", thisMonth(), "")
	showsCosts(s, "beta", thisMonth(), "")
	for i, who := range []string{portaltest.Admin, portaltest.Operator, portaltest.Viewer, portaltest.OneVDC, portaltest.Neighbor} {
		s.Run(who, func(s *portaltest.Stage) {
			b := s.As(who)
			for _, page := range everyPage {
				got := b.Open(page.path).Is(page.status[i])
				if page.status[i] == 404 {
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
				if !strings.HasPrefix(page.path, "/portal/machines") {
					continue
				}
				if got := b.Open(page.path); got.Status == 200 && got.Address != "/portal" {
					s.Errorf("%s sees %s", who, got)
				} else {
					got.Lacks("web-01", "secret-01", "test-01")
				}
			}
		}
	})
}

package app

import (
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// instead fills a field that has a text already.
func (w *window) instead(field, text string) {
	w.t.Helper()
	w.click(field)
	w.Key(ui.Cmd, ui.KeyA)
	w.Type(text)
}

func TestCompliancePage(t *testing.T) {
	servertest.Printer(t)
	kube, shop := servertest.AuditedKube(t)
	kube.Put(t, "/api/v1/namespaces/shop", `{"metadata":{"name":"shop"}}`, "/api/v1/namespaces/shop/pods/web", `{"metadata":{"name":"web","namespace":"shop"},"spec":{"containers":[{"name":"web","image":"nginx","securityContext":{"privileged":true}}]}}`)
	w, c, _, _ := ada(t, shop, `INSERT INTO login_throttles (kind, key, failed_count, first_failed_at, last_failed_at, locked_until)
		VALUES ('ip', '192.0.2.7', 21, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC' + interval '1 hour')`)
	w.click("Compliance")
	w.until("of 100", true)
	w.until("SSH is off for this cluster", true)
	w.until("Firewall on all VMs", true)
	w.click("TFA for root@pam")
	w.until("Add a second factor for root@pam in Datacenter > Permissions > Two Factor.", true)
	w.picture("compliance-checks")
	w.click("Accept the risk")
	w.until("Accept the risk of “TFA for root@pam”?", true)
	w.fill("Reason", "Too short")
	w.click("Accept it") // is off
	w.until("Accept the risk of “TFA for root@pam”?", true)
	w.instead("Reason", "The console is locked in a safe.")
	w.click("Until a day")
	w.picture("compliance-accept")
	w.click("Accept it")
	w.until("The risk is accepted", true)
	w.click("Accepted")
	w.until("By ada@example.test on ", true)
	w.until("The console is locked in a safe.", true)
	w.picture("compliance-accepted")
	w.click("Withdraw")
	w.until("counts as a problem again", true)
	w.click("Go on")
	w.until("The risk is no longer accepted", true)
	w.until("No check is in this list.", true)
	w.click("Everything")
	w.until("Passed", true)
	w.click("Node to check")
	w.click("pve1")
	w.until("TFA for root@pam", false)
	w.click("Check again")
	w.click("To do")

	w.click("Cluster to check")
	w.click("shop (Kubernetes)")
	w.until("Privileged containers", true)
	w.click("Privileged containers")
	w.until("Pod web in shop, container web", true)
	w.picture("compliance-kubernetes")

	files := w.saves()
	w.click("Frameworks")
	w.until("ISO/IEC 27001, 2022", true)
	w.click("ISO/IEC 27001, 2022")
	w.until("Demands of ISO/IEC 27001, 2022", true)
	w.picture("compliance-frameworks")
	w.click("Save a report")
	w.until("is saved", true)
	files.Range(func(name, v any) bool {
		if !strings.HasSuffix(name.(string), ".pdf") || !strings.HasPrefix(v.(string), "%PDF") {
			t.Errorf("%s holds %.100q", name, v)
		}
		return true
	})
	t.Setenv("PROXCENTER_REPORTING_URL", "")
	w.click("Save a report")
	w.until("This server cannot make PDF files", true)

	w.click("Selections")
	w.until("No selections. Every check counts.", true)
	w.click("New selection")
	w.fill("Name", "Few")
	w.click("None of them")
	w.click("Cluster firewall enabled")
	w.click("Weight of Cluster firewall enabled")
	w.click("Double")
	w.picture("compliance-selection")
	w.click("Save")
	w.until("The selection “Few” is saved", true)
	w.until("Every cluster", true)
	w.click("Few")
	w.click("Use it")
	w.until("“Few” is in use", true)
	w.picture("compliance-selections")
	all, err := c.Selections(t.Context())
	if err != nil || len(all) != 1 || !bool(all[0].Used) {
		t.Fatalf("selections %+v %v", all, err)
	}
	if v, err := c.Selection(t.Context(), all[0].ID); err != nil || len(v.Checks) != 1 || v.Checks[0].ID != "cluster_fw_enabled" || v.Checks[0].Weight != 2 {
		t.Errorf("selection %+v %v", v, err)
	}
	w.click("Change")
	w.until("Change “Few”", true)
	w.until("Double", true)
	w.click("Cancel")
	w.click("Delete")
	w.until("It is in use, so every check counts again.", true)
	w.click("Go on")
	w.until("The selection “Few” is deleted", true)

	w.click("Sign-in rules")
	w.until("Shortest password", true)
	w.instead("Keep the audit log for", "7")
	w.click("Save the rules")
	w.until("“Keep the audit log for” is a whole number from 30 up.", true)
	w.instead("Keep the audit log for", "400")
	w.click("Super administrators need a second factor")
	w.click("Save the rules")
	w.until("Enable 2FA on your own account", true)
	w.click("Super administrators need a second factor")
	w.instead("Shortest password", "14")
	w.click("Delete older entries of the audit log for good")
	w.picture("compliance-rules")
	w.click("Save the rules")
	w.until("The server deletes every entry older than 400 days for good", true)
	if r, err := c.SignInRules(t.Context()); err != nil || r.PasswordLength == 14 || r.AuditCleanup {
		t.Errorf("saved without an answer: %+v %v", r, err)
	}
	w.click("Go on")
	w.until("The rules are saved", true)
	if r, err := c.SignInRules(t.Context()); err != nil || r.PasswordLength != 14 || r.AuditDays != 400 || !r.AuditCleanup || r.SecondFactor {
		t.Errorf("rules %+v %v", r, err)
	}

	w.click("Locked sign-ins")
	w.until("192.0.2.7", true)
	w.click("192.0.2.7")
	w.picture("compliance-locks")
	w.click("Unlock")
	w.until("Nothing is locked.", true)
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}

	if err := c.SaveTenant(t.Context(), client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	bob := customer(t, c, tenantCalled(t, c, "Acme"), "bob@example.test", "role_tenant_viewer")
	bob.click("Compliance")
	bob.until("Ask an administrator for “admin.compliance”.", true)
}

// A tenant with clusters of its own has the page, but not the rules of the
// whole server.
func TestComplianceOfTenant(t *testing.T) {
	_, c, _, _ := ada(t, `INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('role_tenant_admin', 'admin.compliance') ON CONFLICT DO NOTHING`)
	if err := c.SaveTenant(t.Context(), client.Tenant{Name: "Acme", Slug: "acme", Kind: client.OwnClusters}); err != nil {
		t.Fatal(err)
	}
	bob := customer(t, c, tenantCalled(t, c, "Acme"), "bob@example.test", "role_tenant_admin")
	bob.click("Compliance")
	bob.until("There is no cluster to check.", true)
	bob.click("Sign-in rules")
	bob.until("The provider of this server sets the rules for passwords and signing in.", true)
	bob.until("Shortest password", false)
	bob.instead("Guests read at once", "7")
	bob.click("Save the rules")
	bob.until("The rules are saved", true)
	bob.picture("compliance-tenant")
	if r, err := c.SignInRules(t.Context()); err != nil || r.AtOnce == 7 {
		t.Errorf("the provider reads %+v %v", r, err)
	}
}

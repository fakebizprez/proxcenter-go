package app

import (
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

func TestInvitesPage(t *testing.T) {
	server, db := servertest.StartMetered(t)
	w, c, cluster := adaOn(t, server, db, servertest.NewCluster(t).Connection())
	ctx := t.Context()
	if err := c.SaveTenant(ctx, client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	servertest.Billed(t, db, tenantCalled(t, c, "Acme").ID, cluster)

	// By hand, into the datacenter of a customer.
	w.click("Users")
	w.click("Invitations")
	w.until("Nobody was invited yet.", true)
	w.click("Invite someone")
	w.fill("Email", "ann@acme.test")
	w.choose("Into", "Acme")
	w.choose("Role", "Tenant Viewer")
	w.choose("It holds", "In the datacenter Shop")
	w.overwrite("The link works for", "99")
	w.click("Invite")
	w.until("A link works for 1 to 30 days.", true)
	w.overwrite("The link works for", "3")
	w.picture("invite")
	w.click("Invite")
	w.until("Pass the link on to ann@acme.test", true)
	w.until("The server sends no letters", true)
	w.until("Whoever has it can join as this person", true)
	w.picture("invite-link")
	w.click("Copy the link")
	w.until("The link is copied", true)
	link := w.Clipboard()
	if !strings.HasPrefix(link, c.Server()+"/portal/invite#") {
		t.Errorf("copied %q", link)
	}
	w.click("I have kept it")
	w.until("open until ", true)
	w.until("In the datacenter Shop", true)
	w.until("passed on by hand", true)
	w.picture("invites")
	if all := strings.Join(w.Texts(), " "); strings.Contains(all, strings.TrimPrefix(link, c.Server()+"/portal/invite#")) {
		t.Error("the link still shows")
	}
	w.click("ann@acme.test")
	w.click("Revoke")
	w.until("Its link stops working at once.", true)
	w.click("Go on")
	w.until("The invitation for ann@acme.test is revoked", true)
	w.until("revoked 20", true)

	// By mail, into the own tenant.
	letters, port := apitest.MailServer(t)
	if err := c.SetMessages(ctx, client.Messages{Severity: "warning", Mail: client.Mail{On: true, Host: "127.0.0.1", Port: port, Security: "none", From: "px@example.test", To: []string{"ops@example.test"}}}); err != nil {
		t.Fatal(err)
	}
	w.click("Invite someone")
	w.fill("Email", "bob@example.test")
	w.takes("Role", "Viewer")
	w.until("Super Admin", false)
	w.click("Invite")
	w.until("A letter to bob@example.test is on its way", true)
	first := <-letters
	w.until("went out 20", true)
	w.until("Where the role says", true)
	w.click("bob@example.test")
	w.click("Send again")
	w.until("the old one stops working", true)
	w.click("Go on")
	if again := <-letters; again == first || !strings.Contains(again, "bob@example.test") {
		t.Errorf("the second letter is %s", again)
	}
	w.until("A letter to bob@example.test is on its way", true)
	w.tracked()

	// Who has no right to it sees why.
	eve := customer(t, c, tenantCalled(t, c, "Acme"), "eve@example.test", "role_tenant_viewer")
	eve.click("Users")
	eve.click("Invitations")
	eve.until("admin.users.view", true)
}

func TestForgotPassword(t *testing.T) {
	w := inside(t)
	at := w.app.client.ForgotPassword()
	w.click("Sign out")
	w.until("Forgot password?", true)
	w.picture("forgot")
	w.click("Forgot password?")
	if got := w.OpenedURLs(); !slices.Equal(got, []string{at}) || !strings.HasSuffix(at, "/portal/password") {
		t.Errorf("opened %q", got)
	}
}

func TestUnknownClients(t *testing.T) {
	w, c, _, _ := ada(t)
	const warns = "With 0 the server knows the address of nobody, also without a proxy in front of it."
	w.click("Compliance")
	w.until("Sign-in rules", true)
	w.click("Sign-in rules")
	w.until("Proxies in front of the server", true)
	w.until(warns, false)
	w.overwrite("Proxies in front of the server", "0")
	w.until(warns, true)
	w.picture("unknown-clients")
	w.click("Save the rules")
	w.until("The rules are saved", true)
	w.until(warns, true)
	if r, err := c.SignInRules(t.Context()); err != nil || r.Proxies != 0 {
		t.Errorf("stored %+v %v", r, err)
	}
	w.overwrite("Proxies in front of the server", "2")
	w.until(warns, false)
	w.tracked()
}

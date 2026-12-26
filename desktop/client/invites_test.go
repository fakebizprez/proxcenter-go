package client

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestInvites(t *testing.T) {
	c, acme, _, exec := owner(t)
	ctx := t.Context()
	list := func(c *Client) (out []Invite) {
		t.Helper()
		out, more, err := c.Invites(ctx)
		if err != nil || more {
			t.Fatalf("%v %v", more, err)
		}
		return out
	}
	if all := list(c); len(all) != 0 {
		t.Errorf("before the first one %+v", all)
	}

	// Without a mail server the link comes back once, to pass on.
	made, err := c.Invite(ctx, Inviting{Email: "ann@acme.test", Role: "role_tenant_viewer", Tenant: acme.ID, VDC: "v1", Days: 3})
	if err != nil || made.Mail != MailOff || !strings.HasPrefix(made.Link, c.Server()+"/portal/invite#") || made.State != InviteOpen || made.Email != "ann@acme.test" {
		t.Fatalf("invited %+v %v", made, err)
	}
	all := list(c)
	if len(all) != 1 || all[0].Tenant.Name != "Acme" || all[0].Role.Name != "Tenant Viewer" || all[0].VDC == nil || all[0].VDC.Name != "Shop" || all[0].Inviter != "ada@example.test" || !all[0].ByHand || !all[0].Again() {
		t.Fatalf("the list has %+v", all)
	}
	if left := time.Until(all[0].Expires); left < 71*time.Hour || left > 73*time.Hour {
		t.Errorf("it works for %v", left)
	}
	_, err = c.Invite(ctx, Inviting{Email: "ann@acme.test", Role: "role_tenant_viewer", Tenant: acme.ID})
	refusedWith(t, err, http.StatusConflict, "open invitation")
	_, err = c.Invite(ctx, Inviting{Email: "eve@acme.test", Role: "role_super_admin"})
	refusedWith(t, err, http.StatusBadRequest, "No link gives this role")

	// The link works: a new person joins with it.
	u, err := url.Parse(made.Link)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := New(c.Server(), "")
	if err != nil {
		t.Fatal(err)
	}
	stranger.http.Transport = c.http.Transport
	if err := stranger.tell(ctx, http.MethodPost, invites+"/accept", map[string]string{"token": u.Fragment, "name": "Ann", "password": password}); err != nil {
		t.Fatal(err)
	}
	if all = list(c); all[0].State != InviteAccepted || all[0].Ended == nil || all[0].Again() {
		t.Errorf("after it was accepted %+v", all)
	}
	if _, err := stranger.SignIn(ctx, "ann@acme.test", password, ""); err != nil {
		t.Errorf("who joined cannot sign in: %v", err)
	}

	// An administrator of a tenant invites into it, and sees only its invitations.
	bob := memberOf(t, c, acme, "bob@example.test", "role_tenant_admin")
	if _, err := c.Invite(ctx, Inviting{Email: "own@example.test", Role: "role_viewer", Hold: Hold{Kind: Everywhere}}); err != nil {
		t.Fatal(err)
	}
	second, err := bob.Invite(ctx, Inviting{Email: "cleo@acme.test", Role: "role_tenant_operator", Hold: Hold{Kind: OnePool, Target: "vdc-acme-shop"}})
	if err != nil {
		t.Fatal(err)
	}
	if all = list(bob); len(all) != 2 || len(list(c)) != 3 {
		t.Errorf("a tenant sees %+v", all)
	}
	_, err = bob.Invite(ctx, Inviting{Email: "dan@acme.test", Role: "role_tenant_viewer", Tenant: Provider})
	refusedWith(t, err, http.StatusForbidden, "Only the provider")

	// Sent again it has another link, by mail now. Revoked it has none.
	letters, port := apitest.MailServer(t)
	if err := c.SetMessages(ctx, Messages{Severity: "warning", Mail: Mail{On: true, Host: "127.0.0.1", Port: port, Security: "none", From: "px@example.test", To: []string{"ops@example.test"}}}); err != nil {
		t.Fatal(err)
	}
	again, err := bob.InviteAgain(ctx, second.ID)
	if err != nil || again.Mail != MailSent || again.Link != "" || again.ByHand || again.Sent == nil {
		t.Errorf("sent again %+v %v", again, err)
	}
	if letter := <-letters; !strings.Contains(letter, "cleo@acme.test") || !strings.Contains(letter, "/portal/invite#") {
		t.Errorf("the letter is %s", letter)
	}
	if err := bob.RevokeInvite(ctx, second.ID); err != nil {
		t.Fatal(err)
	}
	if all = list(bob); all[0].State != InviteRevoked && all[1].State != InviteRevoked {
		t.Errorf("after it was revoked %+v", all)
	}
	_, err = bob.InviteAgain(ctx, second.ID)
	refusedWith(t, err, http.StatusConflict, "has ended")
	exec(`UPDATE invites SET expires_at = now() - interval '1 day' WHERE email = 'own@example.test'`)
	if all = list(c); all[0].State != InviteExpired || !all[0].Again() {
		t.Errorf("one that ran out is %+v", all[0])
	}

	// Who only looks may not invite.
	ann, id := memberOf(t, c, acme, "vic@example.test", "role_tenant_viewer"), all[0].ID
	_, _, err = ann.Invites(ctx)
	_, err2 := ann.Invite(ctx, Inviting{Email: "x@acme.test", Role: "role_tenant_viewer"})
	_, err3 := ann.InviteAgain(ctx, id)
	for what, err := range map[string]error{"list": err, "invite": err2, "again": err3, "revoke": ann.RevokeInvite(ctx, id)} {
		if !Forbidden(err) {
			t.Errorf("a viewer may %s: %v", what, err)
		}
	}
}

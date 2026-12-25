package app

import (
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/signin/ldaptest"
	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

func TestSignInPage(t *testing.T) {
	w := inside(t)
	people, ca := ldaptest.New(t, true)
	c := w.app.client
	d, err := c.Directory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	d.CA, d.Address, d.Base = ca, people.Address(), "dc=example,dc=test"
	d.Mapping = []client.MappedGroup{{Group: "Others", Role: "role_viewer"}}
	if err := c.SetDirectory(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	w.click("Sign-in")
	w.until("Let people of the directory sign in", true)
	w.click("Let people of the directory sign in")
	w.fill("Account to look people up", "cn=reader,dc=example,dc=test")
	w.fill("Password of the account", "read")
	w.fill("User name", "eve")
	w.click("Try")
	w.until("Found Eve, eve@example.test.", true)
	w.until("They would get the role Viewer", true)
	w.picture("directory")
	w.click("Save")
	w.until("The settings of the directory are saved", true)
	kept, err := c.Directory(t.Context())
	if err != nil || !kept.On || !kept.HasPassword || len(kept.Mapping) != 1 {
		t.Errorf("stored %+v %v", kept, err)
	}

	w.click("Single sign-on")
	w.until("/api/auth/callback/oidc", true)
	w.click("Let people of the identity provider sign in")
	w.fill("Issuer", "https://login.example.test")
	w.fill("Client ID", "proxcenter")
	w.fill("Client secret", "sso-secret")
	w.click("Add a group")
	w.fill("Group", "ops")
	w.picture("sso")
	w.click("Offer to sign in with an account of ProxCenter")
	w.click("Save")
	w.until("Hide the sign-in with a ProxCenter account?", true)
	w.click("Cancel")
	w.click("Offer to sign in with an account of ProxCenter")
	w.click("Save")
	w.until("The settings of single sign-on are saved", true)
	v, err := c.ProviderSSO(t.Context())
	if err != nil || !v.On || !v.Local || !v.HasSecret || len(v.Mapping) != 1 || v.Mapping[0].Group != "ops" || v.Mapping[0].Tenant != "default" {
		t.Errorf("stored %+v %v", v, err)
	}
	if w.HasText("sso-secret") {
		t.Error("the secret is shown")
	}

	// Now with an account of the directory.
	w.app.post(func() { w.app.leave("") })
	w.until("Directory account", true)
	w.click("Directory account")
	w.app.post(func() { w.app.email.Set("") })
	w.until("User name", true)
	w.fill("User name", "eve")
	w.fill("Password", "eve-secret")
	w.picture("directory sign-in")
	w.click("Sign in")
	w.until("Overview", true)
	if u, err := c.User(t.Context()); err != nil || u == nil || !strings.EqualFold(u.Email, "eve@example.test") {
		t.Errorf("signed in as %+v %v", u, err)
	}
}

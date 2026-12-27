package app

import (
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// reads returns the text that shows after another.
func (w *window) reads(label string) string {
	w.t.Helper()
	all := w.Texts()
	for i, v := range all {
		if v == label && i+1 < len(all) {
			return all[i+1]
		}
	}
	w.t.Fatalf("no %q, it shows %q", label, all)
	return ""
}

// signsIn signs in on the page that shows after signing out.
func (w *window) signsIn(password string) {
	w.t.Helper()
	w.signsInAs("ada@example.test", password)
}

func (w *window) signsInAs(email, password string) {
	w.t.Helper()
	w.until("Other server", true)
	w.overwrite("Email", email)
	w.fill("Password", password)
	w.click("Sign in")
}

func TestOwnAccount(t *testing.T) {
	w, c, _, _ := ada(t)
	ctx := t.Context()
	w.click("Ada")
	w.until("Where you are signed in", true)
	w.until("Your password alone is enough", true)
	w.overwrite("Name", "Ada L.")
	w.click("Save the name")
	w.until("Your name is saved", true)

	// A second factor. Its key goes into the app of the user.
	w.click("Set up a second factor")
	w.until("Scan this with an authenticator app", true)
	w.picture("factor")
	secret := strings.ReplaceAll(w.key(), " ", "")
	w.click("Code of the new app")
	w.Type(servertest.Code(secret, 1))
	w.until("Keep these recovery codes", true)
	w.picture("factor-codes")
	first := strings.Fields(w.reads("Recovery codes"))[0]
	w.click("Done")
	w.until("Keep these recovery codes", true)
	w.click("I have kept them")
	w.click("Done")
	w.until("Recovery codes left: 10", true)
	w.picture("account")

	// A wrong password does not end the session.
	w.click("Turn it off")
	w.fill("Your password", "wrong")
	w.fill("Code of your second factor", "123456")
	w.click("Turn it off")
	w.until("The password or the code is wrong.", true)
	w.picture("factor-off")
	w.click("Cancel")
	if f, err := c.OwnFactor(ctx); err != nil || !f.On || f.Left != 10 {
		t.Errorf("factor %+v %v", f, err)
	}

	// Signed in somewhere else, with a recovery code.
	codes, err := c.NewRecoveryCodes(ctx, client.Proof{Password: password, Code: first})
	if err != nil || len(codes) != 10 {
		t.Fatalf("%q %v", codes, err)
	}
	other, err := client.New(c.Server(), w.app.kept.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.SignIn(ctx, "ada@example.test", password, codes[0]); err != nil {
		t.Fatal(err)
	}
	w.click("Rights")
	w.click("Ada L.")
	w.until("Sign out", true)
	w.until("Recovery codes left: 9", true)
	w.until(", last seen ", true) // the button works once the list is there, which comes by itself
	w.click("Sign out everywhere else")
	w.click("Go on")
	w.until("You are signed out everywhere else", true)
	if u, err := other.User(ctx); err == nil && u != nil {
		t.Errorf("still signed in elsewhere: %+v", u)
	}

	// Off again, with a recovery code. A new password then ends this session.
	w.click("Turn it off")
	w.fill("Your password", password)
	w.fill("Code of your second factor", codes[1])
	w.click("Turn it off")
	w.until("Your password alone is enough", true)
	w.fill("New password", "another-horse-9")
	w.fill("Once more", "another-horse-8")
	w.until("The two are not the same.", true)
	w.overwrite("Once more", "another-horse-9")
	w.click("Change the password")
	w.until("Sign in with the new one.", true)
	w.signsIn("another-horse-9")
	w.until("Guests running", true)
	w.tracked()
}

// key is the key of the second factor that shows.
func (w *window) key() string { w.t.Helper(); return w.reads("Key") }

func TestMustEnroll(t *testing.T) {
	w, _, _, _ := ada(t)
	if _, err := w.db.Exec(t.Context(), `UPDATE users SET require_2fa_enrollment = true`); err != nil {
		t.Fatal(err)
	}
	w.click("Sign out")
	w.signsIn(password)
	w.until("Your administrator wants you to use an authenticator app.", true)
	w.until("Scan this", true)
	w.picture("enroll")
	w.click("Code of the new app")
	w.Type("000000")
	w.until("The code of the new app is wrong.", true)
	w.Type(servertest.Code(strings.ReplaceAll(w.key(), " ", ""), 0))
	w.until("Keep these recovery codes", true)
	w.click("I have kept them")
	w.click("Done")
	w.until("Guests running", true)
	w.until("web", false)
	w.click("Guests")
	w.until("web", true)
}

func TestTenantSwitch(t *testing.T) {
	w, c, _, _ := ada(t)
	if err := c.SaveTenant(t.Context(), client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	w.until("You work in", false)
	w.click("Sign out")
	w.signsIn(password)
	w.until("You work in", true)
	w.click("Rights")
	w.until("Help desk", true)
	w.choose("You work in", "Acme")
	w.until("Clusters", true)
	w.click("Rights")
	w.until("Operator", true)
	w.until("Help desk", false)
	w.picture("in-tenant")
	w.click("Notices")
	w.until("You work in the tenant of a customer.", true)
	w.choose("You work in", "Default")
	w.until("Guests running", true)
	w.click("Notices")
	w.until("No messages.", true)

	// A message for everyone stands above every page until it is closed.
	w.click("Write a message")
	w.fill("Message", "The network is down on Sunday.")
	w.choose("Look", "Warning")
	w.click("Until")
	w.picture("message")
	w.click("Save")
	w.until("Close", true)
	w.until("No messages.", false)
	w.picture("messages")
	if all, err := w.app.client.Posts(t.Context()); err != nil || len(all) != 1 || all[0].Until == nil || time.Until(*all[0].Until) < 22*time.Hour || all[0].Background != "#92400e" || !all[0].Closable {
		t.Errorf("posts %+v %v", all, err)
	}
	w.click("Close this message")
	w.until("Close", false)
	w.click("Guests")
	w.until("The network is down on Sunday.", false)
	w.click("Sign out")
	w.signsIn(password)
	w.until("Guests running", true)
	time.Sleep(50 * time.Millisecond)
	w.until("The network is down on Sunday.", false)

	// Only for customers.
	w.click("Notices")
	w.until("The network is down on Sunday.", true)
	w.click("The network is down on Sunday.")
	w.click("Change")
	w.choose("For", "People of some tenants")
	w.until("Reading…", false)
	w.click("Acme")
	w.click("Save")
	w.until("Change the message", false)
	w.until("People of some tenants", true)
	if all, err := w.app.client.Notices(t.Context()); err != nil || len(all) != 0 {
		t.Errorf("the provider still reads %+v %v", all, err)
	}
	w.tracked()
}

package app

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// connected returns a client that trusts a server of a test.
func connected(t *testing.T, server *httptest.Server) (*client.Client, string) {
	t.Helper()
	stranger, err := client.New(server.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = stranger.NeedsSetup(t.Context())
	var no *client.Untrusted
	if !errors.As(err, &no) {
		t.Fatalf("a certificate nobody vouches for: %v", err)
	}
	c, err := client.New(server.URL, no.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	return c, no.Fingerprint
}

// windowOf opens a window for someone who is signed in already.
func windowOf(t *testing.T, c *client.Client, fingerprint string) *window {
	t.Helper()
	raw, err := json.Marshal(kept{Server: c.Server(), Fingerprint: fingerprint, Cookies: c.Cookies()})
	if err != nil {
		t.Fatal(err)
	}
	w := open(t, &keeper{raw: raw})
	w.until("Guests running", true)
	return w
}

// ada starts a server with one cluster, and opens the window of its first
// administrator. It returns the id of the cluster. sql adds rows to the
// database that take time to come about.
func ada(t *testing.T, sql ...string) (w *window, c *client.Client, pve *servertest.Cluster, cluster string) {
	t.Helper()
	w, c, pve, cluster, _ = adaDB(t, sql...)
	return w, c, pve, cluster
}

// adaDB is ada with the database.
func adaDB(t *testing.T, sql ...string) (w *window, c *client.Client, pve *servertest.Cluster, cluster string, db *pgxpool.Pool) {
	t.Helper()
	server, db := servertest.StartDB(t)
	pve = servertest.NewCluster(t)
	w, c, cluster = adaOn(t, server, db, pve.Connection(), sql...)
	return w, c, pve, cluster, db
}

// adaOn is adaDB on a server that runs already, with another cluster.
func adaOn(t *testing.T, server *httptest.Server, db *pgxpool.Pool, connection map[string]any, sql ...string) (w *window, c *client.Client, cluster string) {
	t.Helper()
	c, fingerprint := connected(t, server)
	ctx := t.Context()
	for _, q := range sql {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	made, err := client.Send[struct{ Data struct{ ID string } }](ctx, c, http.MethodPost, "/api/v1/connections", connection)
	if err != nil {
		t.Fatal(err)
	}
	w = windowOf(t, c, fingerprint)
	w.db = db
	return w, c, made.Data.ID
}

// member makes a user in a tenant.
func member(t *testing.T, c *client.Client, tenant client.Tenant, email, role string) {
	t.Helper()
	ctx := t.Context()
	if err := c.AddAccount(ctx, "", email, password); err != nil {
		t.Fatal(err)
	}
	all, err := c.Accounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(all, func(v client.Account) bool { return v.Email == email })
	if err := c.AddMember(ctx, tenant, all[at].ID, role, true); err != nil {
		t.Fatal(err)
	}
}

// customer makes a user in a tenant and opens their window.
func customer(t *testing.T, c *client.Client, tenant client.Tenant, email, role string) *window {
	t.Helper()
	ctx := t.Context()
	member(t, c, tenant, email, role)
	stranger, err := client.New(c.Server(), "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = stranger.NeedsSetup(ctx)
	var no *client.Untrusted
	if !errors.As(err, &no) {
		t.Fatal(err)
	}
	own, err := client.New(c.Server(), no.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := own.SignIn(ctx, email, password, ""); err != nil {
		t.Fatal(err)
	}
	return windowOf(t, own, no.Fingerprint)
}

func tenantCalled(t *testing.T, c *client.Client, name string) client.Tenant {
	t.Helper()
	all, err := c.Tenants(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	v := pick(all, func(v client.Tenant) string { return v.Name }, name)
	if v == nil {
		t.Fatalf("no tenant %s in %+v", name, all)
	}
	return *v
}

// saves collects the files the user saves.
func (w *window) saves() *sync.Map {
	files := &sync.Map{}
	w.app.host.SaveFile = func(name string, raw []byte) (bool, error) {
		files.Store(name, string(raw))
		return true, nil
	}
	return files
}

// choose opens the list of a field and takes one of its options.
func (w *window) choose(field, option string) {
	w.t.Helper()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		w.click(field) // off until its options are read
		w.Key(0, ui.KeySpace)
		w.Frame()
		if w.HasText(option) || time.Now().After(end) {
			break
		}
	}
	w.click(option)
}

func TestTenantsPage(t *testing.T) {
	w, c, _, _ := ada(t)
	w.click("Tenants")
	w.until("Ids of guests", true)
	w.click("New tenant")
	w.until("Give the tenant a name.", true)
	w.fill("Name", "Acme")
	w.fill("Short name", "Acme!")
	w.until("small letters", true)
	w.picture("tenant-new")
	for range "Acme!" {
		w.Key(0, ui.KeyBackspace)
	}
	w.Type("acme")
	w.fill("Ids of its guests from", "1000")
	w.until("Fill in both ids", true)
	w.fill("to", "1999")
	w.click("Save")
	w.until("“Acme” is saved", true)
	w.until("1000 to 1999", true)
	w.picture("tenants")

	w.click("Acme")
	w.click("Details")
	w.until("a member", true)
	if err := c.AddAccount(t.Context(), "Bob", "bob@example.test", password); err != nil {
		t.Fatal(err)
	}
	w.click("Add a member")
	w.until("Without a role", true)
	w.choose("User", "Bob, bob@example.test")
	w.picture("tenant-member")
	w.click("Add")
	w.until("They are in “Acme” now", true)
	w.until("bob@example.test", true)
	w.picture("tenant-members")

	w.click("Single sign-on")
	w.until("Not set up.", true)
	w.click("Members can sign in at their own identity provider")
	w.fill("Issuer address", "http://10.0.0.5/realms/acme")
	w.fill("Client id", "proxcenter")
	w.fill("Client secret", "hush-hush")
	w.click("Save")
	w.until("public address", true) // the refusal of the server
	w.picture("tenant-sso")
	w.Scroll(ui.Point{X: 500, Y: 500}, 0, 900)
	w.click("Add a group")
	w.fill("Group", "admins")
	w.choose("Role of its members", "Tenant Admin")
	w.click("Add")
	w.until("admins: Tenant Admin, everywhere in the tenant", true)
	w.click("The addresses may be inside your own network")
	w.picture("tenant-sso-end")
	w.click("Save")
	w.until("The sign-in of “Acme” is saved", true)
	w.until("Members sign in with SSO.", true)
	if w.HasText("hush-hush") {
		t.Error("the secret is shown again")
	}
	w.click("Back")

	// Bob is signed out as the tenant is paused.
	bob := customer(t, c, tenantCalled(t, c, "Acme"), "eve@example.test", "")
	bob.click("Tenants")
	bob.until("Only the provider of this server sees this page", true)
	w.until("1000 to 1999", true)
	w.click("Acme")
	w.click("Pause")
	w.until("Its members are signed out", true)
	w.click("Go on")
	w.until("“Acme” is paused", true)
	w.until("Let in again", true)
	bob.click("Alerts")
	bob.until(sessionOver, true)

	w.click("Delete")
	w.until("Type its name to go on", true)
	w.fill("Type its name to go on", "Acm")
	w.click("Delete it") // too early
	w.until("Type its name to go on", true)
	w.picture("tenant-delete")
	w.fill("Type its name to go on", "e")
	w.click("Delete it")
	w.until("“Acme” is deleted", true)
	w.until("1000 to 1999", false)
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}
}

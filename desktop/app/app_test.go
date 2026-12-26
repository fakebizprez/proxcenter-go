package app

import (
	"context"
	"image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/egoist/mygo/ui"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness"
)

const password = "correct-horse-9"

type keeper struct {
	sync.Mutex
	raw []byte
}

func (m *keeper) Load() ([]byte, error) { m.Lock(); defer m.Unlock(); return m.raw, nil }
func (m *keeper) Save(raw []byte) error { m.Lock(); defer m.Unlock(); m.raw = raw; return nil }

func (m *keeper) text() string { raw, _ := m.Load(); return string(raw) }

type window struct {
	*ui.Tester
	t       *testing.T
	screens []string
	closed  bool // the windows, at the sign-out
	shell   chan io.ReadWriteCloser
	file    []byte // what was saved last
	app     *App
	signIn  func(address string, arrived func(string) bool, done func(string))
	db      *pgxpool.Pool // set by ada, for what no page can make
}

func open(t *testing.T, vault Vault) *window {
	t.Helper()
	w := &window{t: t, shell: make(chan io.ReadWriteCloser, 1)}
	w.app = New(Host{Vault: vault, OpenSignIn: func(address string, arrived func(string) bool, done func(string)) error {
		w.signIn(address, arrived, done)
		return nil
	}, OpenScreen: func(title string, _ func(context.Context) (io.ReadWriteCloser, string, error)) error {
		w.screens = append(w.screens, title)
		return nil
	}, SaveFile: func(_ string, content []byte) (bool, error) { w.file = content; return true, nil }, OpenFile: func() (string, []byte, error) { return "saved.json", w.file, nil },
		CloseWindows: func() { w.closed = true }, OpenShell: func(title string, shell io.ReadWriteCloser) error {
			w.shell <- shell
			return nil
		}})
	for _, is := range w.app.unfolded {
		is.Set(true)
	}
	w.Tester = ui.NewTester(w.app.View, 1100, 2200) // as high as the whole sidebar, because only what is in view can be clicked
	t.Cleanup(w.Close)
	return w
}

// until waits for a text to show, or to go.
func (w *window) until(text string, shown bool) {
	w.t.Helper()
	for end := time.Now().Add(20 * time.Second); w.HasText(text) != shown; w.Frame() {
		if time.Now().After(end) {
			w.t.Fatalf("waited for %q (%v), it shows %q", text, shown, w.Texts())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (w *window) click(name string) {
	w.t.Helper()
	if err := w.Click(name); err != nil {
		w.t.Fatalf("%v, it shows %q", err, w.Texts())
	}
}

func (w *window) fill(field, text string) {
	w.t.Helper()
	w.click(field)
	w.Type(text)
}

// overwrite puts a text in place of what a field has.
func (w *window) overwrite(field, text string) {
	w.t.Helper()
	w.click(field)
	w.Key(ui.Cmd, ui.KeyA)
	w.Type(text)
}

// picture keeps what shows, to look at.
func (w *window) picture(name string) {
	dir := os.Getenv("DESKTOP_PICTURES")
	if dir == "" {
		return
	}
	w.Advance(time.Second)
	f, err := os.Create(filepath.Join(dir, name+".png"))
	if err != nil {
		w.t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, w.Image()); err != nil {
		w.t.Fatal(err)
	}
}

func TestApp(t *testing.T) {
	server, pve, vault := servertest.Start(t), servertest.NewCluster(t), &keeper{}
	w := open(t, vault)
	w.until("Connect to ProxCenter", true)
	w.picture("server")
	w.fill("Server", server.URL)
	w.click("Connect")
	w.until("Trust this certificate?", true)
	if w.HasText("not the certificate you trusted before") {
		t.Error("a first certificate is shown as a changed one")
	}
	w.picture("trust")
	w.click("Trust it")

	w.until("Set up ProxCenter", true)
	w.fill("Setup token", servertest.SetupToken)
	w.fill("Name", "Ada")
	w.fill("Email", "ada@example.test")
	w.fill("Password", password)
	w.picture("setup")
	w.click("Create administrator")
	w.until("Guests running", true)
	w.until("0 of 0", true)
	if strings.Contains(vault.text(), password) {
		t.Error("the password was kept")
	}

	_, err := client.Send[any](t.Context(), w.app.client, http.MethodPost, "/api/v1/connections", pve.Connection())
	if err != nil {
		t.Fatal(err)
	}
	w.click("Refresh")
	w.until("1 of 2", true)
	w.picture("overview")

	w.click("Guests")
	w.until("dns", true)
	w.picture("guests")
	w.click("web")
	w.click("Favorite")
	w.until("★ web", true)
	w.click("Only favorites")
	w.until("dns", false)
	w.picture("favorites")
	w.click("No favorite")
	w.until("★ web", false)
	w.click("Only favorites")
	w.until("dns", true)
	w.click("web")
	w.click("Shut down")
	w.until("Its system is asked to shut down.", true)
	w.picture("question")
	pve.Calls()
	w.click("Cancel")
	w.Advance(time.Second)
	changes := func() []string {
		return slices.DeleteFunc(pve.Calls(), func(c string) bool {
			return !strings.Contains(c, `"method":"POST"`) && !strings.Contains(c, `"method": "POST"`)
		})
	}
	if sent := changes(); len(sent) > 0 {
		t.Errorf("a cancelled question sent %q", sent)
	}
	w.click("Shut down")
	w.until("Its system is asked to shut down.", true)
	w.click("Go on")
	w.until("web is shutting down", true)
	if sent := changes(); len(sent) != 1 || !strings.Contains(sent[0], "/nodes/pve1/qemu/100/status/shutdown") {
		t.Errorf("sent %q", sent)
	}

	// The details of a guest.
	w.click("web")
	w.click("Details")
	w.until("cores", true)
	w.picture("config")
	w.click("Change")
	w.fill("Processors", "x")
	w.until("must be a whole number", true)
	w.picture("change")
	w.Key(0, ui.KeyBackspace)
	w.Type("2")
	w.overwrite("Tags, with a space between them", "prod shop")
	w.click("Save")
	w.until("web is changed", true)
	if sent := pve.Calls(); !slices.ContainsFunc(sent, func(c string) bool {
		return strings.Contains(c, "/qemu/100/config") && strings.Contains(c, `"cores":["42"]`) && strings.Contains(c, `"tags":["prod;shop"]`)
	}) {
		t.Errorf("sent %q", sent)
	}
	w.click("Move")
	w.until("Move “web”", true)
	w.click("pve2")
	w.picture("move")
	w.click("Move it")
	w.until("The move to pve2 has started", true)
	if sent := changes(); !slices.ContainsFunc(sent, func(c string) bool {
		return strings.Contains(c, "/qemu/100/migrate") && strings.Contains(c, `"target":["pve2"]`)
	}) {
		t.Errorf("sent %q", sent)
	}
	w.click("Snapshots")
	w.until("before the update", true)
	w.click("Take a snapshot")
	w.click("Name")
	w.Type("now")
	w.picture("take")
	w.click("Take it")
	w.until("The snapshot has started", true)
	if sent := changes(); len(sent) != 1 || !strings.Contains(sent[0], "/nodes/pve1/qemu/100/snapshot") {
		t.Errorf("sent %q", sent)
	}
	w.click("before")
	w.click("Roll back")
	w.until("is lost", true)
	w.picture("rollback")
	w.click("Go on")
	w.until("The rollback has started", true)
	if sent := changes(); len(sent) != 1 || !strings.Contains(sent[0], "/snapshot/before/rollback") {
		t.Errorf("sent %q", sent)
	}
	w.click("Screen")
	if !slices.Equal(w.screens, []string{"web"}) {
		t.Errorf("the screens %q opened", w.screens)
	}
	w.click("Backups")
	w.until("local on pve1", true)
	w.picture("backups")
	w.click("Back up now")
	w.until("Choose where", true)
	w.until("Reading…", false)
	w.click("local")
	w.picture("backup")
	w.click("Start")
	w.until("The backup has started", true)
	if sent := changes(); len(sent) != 1 || !strings.Contains(sent[0], "/nodes/pve1/vzdump") {
		t.Errorf("sent %q", sent)
	}
	w.click("Tasks")
	w.until("qmstart", true)
	w.picture("tasks")
	w.click("Back")

	w.click("Storage")
	w.until("templates of containers", true)
	w.picture("storage")
	w.click("Running tasks")
	w.until("Start VM", true)

	// What happened.
	w.click("Events")
	w.until("qmstart (web) - running", true)
	w.picture("events")
	w.fill("Search events", "nobody")
	w.until("Nothing fits.", true)
	if _, err := client.Send[any](t.Context(), w.app.client, http.MethodPost, "/api/v1/alerts", map[string]any{"severity": "crit", "message": "The disk is full", "source": "lab", "entityName": "pve1"}); err != nil {
		t.Fatal(err)
	}
	w.click("Alerts")
	w.until("The disk is full", true)
	w.click("The disk is full")
	w.picture("alerts")
	w.click("Acknowledge")
	w.until("The disk is full", false)
	w.click("Acknowledged")
	w.until("The disk is full", true)
	w.click("The disk is full")
	w.click("Silence")
	w.until("sends no messages", true)
	w.click("Silence it")
	w.until("The alert is silenced", true)
	w.click("Alert rules")
	w.until("No rules", true)
	w.click("New alert rule")
	w.until("Give the rule a name", true)
	w.fill("Name", "Busy node")
	w.click("A node")
	w.until("Which", true)
	w.picture("alertrule")
	w.click("Save")
	w.until("Processor use above 90 % for 5 min", true)
	w.until("pve1 (lab)", true)
	w.click("Busy node")
	w.click("Turn off")
	w.until("“Busy node” is changed", true)
	w.click("Silenced")
	w.until("The disk is full", true)
	w.click("The disk is full")
	w.click("End the silence")
	w.until("No alert is silenced", true)
	w.click("Messages")
	w.until("Send e-mail", true)
	w.click("Add an address")
	w.until("It is stored encrypted", true)
	w.fill("Name", "Chat")
	w.fill("Address", "https://chat.example.test/secret")
	w.click("Add")
	w.until("Chat, at a new address", true)
	w.click("Save")
	w.until("Chat, at chat.example.test", true)
	w.picture("messages")
	w.click("Audit log")
	w.until("alerts", true)
	w.picture("audit")
	w.fill("Search the audit log", "snapshot")
	w.until("alerts", false)

	w.click("Users")
	w.until("ada@example.test", true)
	w.click("Add a user")
	w.fill("Email", "bob@example.test")
	w.fill("Password", "short")
	w.click("Add")
	w.fill("Password", "er-horse-7")
	w.picture("adduser")
	w.click("Add")
	w.until("bob@example.test is added", true)
	w.until("never", true) // the last sign-in of Bob
	w.click("bob@example.test")
	w.picture("users")
	w.click("Roles")
	w.until("No roles, so no rights.", true)
	w.click("Give a role")
	w.until("Viewer", true)
	w.click("Operator")
	w.choose("It holds", "In a cluster")
	w.choose("Which", "lab")
	w.picture("giverole")
	w.click("Give it")
	w.until("bob@example.test has the role", true)
	w.until("No roles, so no rights.", false)
	w.until("In the cluster lab", true)
	w.click("Operator")
	w.click("Take away")
	w.until("They lose the rights", true)
	w.click("Go on")
	w.until("No roles, so no rights.", true)
	w.click("Back")
	w.until("ada@example.test", true)

	w.click("Guests")
	w.until("dns", true)

	w.click("New guest")
	w.until("Storage of the disk", true)
	w.until("vmbr0", true)
	w.until("The name can have", true)
	w.fill("Name", "fresh")
	w.until("The name can have", false)
	w.click("Install from")
	w.Key(0, ui.KeyDown)
	w.click("local:iso/debian-13.iso")
	w.picture("create")
	pve.Calls()
	w.click("Create")
	w.until("“fresh” is being made", true)
	if sent := pve.Calls(); !slices.ContainsFunc(sent, func(c string) bool {
		return strings.Contains(c, `\"name\":\"fresh\"`) && strings.Contains(c, `\"ide2\":\"local:iso/debian-13.iso,media=cdrom\"`)
	}) {
		t.Errorf("sent %q", sent)
	}
	w.click("New guest")
	w.click("Container")
	w.until("Password of root", true)
	w.until("vmbr0", true)
	w.fill("Name", "box")
	w.until("Choose a template", true)
	w.picture("container")
	w.click("Cancel")
	w.until("Password of root", false)

	w.click("dns")
	w.click("Details")
	w.click("Delete")
	w.fill("Type its name to go on", "dn")
	w.click("Delete it") // too early
	w.fill("Type its name to go on", "s")
	w.picture("delete")
	pve.Calls()
	w.click("Delete it")
	w.until("“dns” is being deleted", true)
	if sent := pve.Calls(); !slices.ContainsFunc(sent, func(c string) bool { return strings.Contains(c, "DELETE") && strings.Contains(c, "/lxc/200") }) {
		t.Errorf("sent %q", sent)
	}
	w.until("Shut down", true)

	w.fill("Search guests", "infra pve2")
	w.until("web", false)
	if !w.HasText("dns") {
		t.Errorf("the search hides the guest it names: %q", w.Texts())
	}
	w.click("Nodes")
	w.until("pve2", true)
	w.picture("nodes")
	pve.Play = func(ctx context.Context, conn *websocket.Conn) {
		_, _, _ = conn.Read(ctx)
		_ = conn.Write(ctx, websocket.MessageText, []byte("OK"))
		_ = conn.Write(ctx, websocket.MessageBinary, []byte("root@pve1:~# "))
		_, _, _ = conn.Read(ctx)
	}
	w.click("pve1")
	w.click("Details")
	w.until("pve-manager", true)
	w.picture("node")
	w.click("Disks")
	w.until("97 %", true)
	w.click("Log")
	w.until("second line", true)
	w.click("Restart")
	w.fill("Type its name to go on", "pve")
	w.click("Restart it") // too early
	w.until("They stop with it", true)
	w.picture("restart")
	w.click("Cancel")
	w.until("They stop with it", false)
	if sent := pve.Calls(); slices.ContainsFunc(sent, func(c string) bool { return strings.Contains(c, "reboot") }) {
		t.Errorf("sent %q", sent)
	}
	w.click("Back")
	w.click("pve1")
	w.click("Shell")
	var shell io.ReadWriteCloser
	for end := time.Now().Add(20 * time.Second); shell == nil && time.Now().Before(end); w.Frame() {
		select {
		case shell = <-w.shell:
		case <-time.After(5 * time.Millisecond):
		}
	}
	if shell == nil {
		t.Fatalf("no shell opened, it shows %q", w.Texts())
	}
	prompt := make([]byte, 13)
	if _, err := io.ReadFull(shell, prompt); err != nil || string(prompt) != "root@pve1:~# " {
		t.Errorf("the shell said %q %v", prompt, err)
	}
	_ = shell.Close()
	w.click("Rights")
	w.until("Operator", true)
	w.click("New role")
	w.fill("Name", "Watcher")
	w.until("Rights chosen: 0", true)
	w.fill("Search rights", "vm.view")
	w.until("View VMs and their details", true)
	w.until("vm.start", false)
	w.click("vm.view")
	w.until("Rights chosen: 1", true)
	w.picture("role")
	w.click("Save")
	w.until("“Watcher” is saved", true)
	w.until("Operator", true)
	w.picture("roles")
	w.click("Operator")
	w.until("Copy it instead", true)

	w.click("Ceph")
	w.until("1 osds down", true)
	w.until("Flags set: nobackfill", true)
	w.picture("ceph")
	w.click("Do not copy data")
	w.until("Stop copying data", true)
	w.click("Go on")
	w.until("Ceph waits for disks that are gone", true)
	w.click("Disks")
	w.click("osd.0")
	w.click("Take out")
	w.until("Take osd.0 out?", true)
	w.until("Ceph says that this is not safe. 3 PGs are at risk", true)
	w.picture("osds")
	w.click("Cancel")
	w.click("Pools")
	w.until("3, at least 2", true)

	w.click("Images")
	w.fill("Search images", "Debian")
	w.until("your own", false)
	w.picture("images")
	w.click("Search images")
	w.fill("Search images", " 13")
	w.until("Debian 13 (Trixie)", true)
	w.click("Debian 13 (Trixie)")
	w.click("Make a guest")
	w.until("Give a password", false)
	w.fill("Name", "from-image")
	w.until("Give a password", true)
	w.fill("Password", "secret 1")
	w.until("Give a password", false)
	w.fill("Address", "10.0.0.5")
	w.until("Write the address with its network", true)
	w.picture("deploy")
	w.click("Cancel")
	w.until("Make it", false)
	w.click("Made from them")
	w.until("No guest was made from an image yet", true)

	w.click("Networks")
	w.until("Changes wait", true)
	w.until("will be changed", true)
	w.click("staff")
	w.until("10.20.0.100-10.20.0.200", true)
	w.picture("networks")
	w.click("Change")
	w.until("Change the VNet", true)
	w.fill("Tag", "2")
	pve.Calls()
	w.click("Save")
	w.until("Apply the changes to use it", true)
	if sent := pve.Calls(); !slices.ContainsFunc(sent, func(c string) bool { return strings.Contains(c, `"tag":["202"]`) }) {
		t.Errorf("sent %q", sent)
	}
	w.click("New subnet")
	w.until("Hide guests behind", true)
	w.picture("subnet")
	w.click("Cancel")
	w.until("Hide guests behind", false)
	w.click("Zones")
	w.click("New zone")
	w.until("Bridge that carries the VLANs", true)
	w.picture("zone")
	w.click("VXLAN")
	w.until("Addresses of the nodes", true)
	w.click("Cancel")
	w.until("Addresses of the nodes", false)
	// An apply shows what it takes. Here somebody adds to that before it is confirmed.
	w.click("Apply")
	w.until("The zone “lab” will be made", true)
	w.until("alias: Old name → Staff", true)
	w.picture("apply")
	pve.Calls()
	pve.Answer("GET /cluster/sdn/controllers", []any{map[string]any{"controller": "late", "type": "evpn", "state": "new", "pending": map[string]any{"asn": 65000}}})
	w.click("Apply it")
	w.until("so nothing was applied", true)
	w.until("The controller “late” will be made", true)
	w.picture("apply-again")
	applied := func(c string) bool { return strings.Contains(c, `"method":"PUT","path":"/api2/json/cluster/sdn"`) }
	if sent := pve.Calls(); slices.ContainsFunc(sent, applied) {
		t.Errorf("applied a list that nobody has seen: %q", sent)
	}
	w.click("Apply it")
	w.until("The nodes load their network", true)
	if sent := pve.Calls(); !slices.ContainsFunc(sent, applied) {
		t.Errorf("not applied: %q", sent)
	}
	w.until("so nothing was applied", false)

	w.click("Firewall")
	w.until("office", true)
	w.until("in drop, out accept", true)
	w.picture("firewall")
	w.click("Rule 1")
	w.click("Change")
	w.until("Change the rule", true)
	w.fill("Port", "22")
	w.picture("rule")
	pve.Calls()
	w.click("Save")
	w.until("The rule is changed", true)
	if sent := pve.Calls(); !slices.ContainsFunc(sent, func(c string) bool { return strings.Contains(c, `"body":{"digest":["abc"],"dport":["2222"]}`) }) {
		t.Errorf("sent %q", sent)
	}
	w.click("Rule 2")
	w.click("Delete")
	w.until("Delete this rule?", true)
	w.click("Cancel")
	w.until("Delete this rule?", false)

	w.click("Backup jobs")
	w.until("web only", true)
	w.picture("jobs")
	w.click("nightly")
	w.click("Change")
	w.until("100 web", true)
	w.fill("Daily", "7")
	w.picture("job")
	pve.Calls()
	w.click("Save")
	w.until("The backup job is saved", true)
	if sent := pve.Calls(); !slices.ContainsFunc(sent, func(c string) bool {
		return strings.Contains(c, `"body":{"prune-backups":["keep-last=3,keep-hourly=1,keep-daily=7"]}`)
	}) {
		t.Errorf("sent %q", sent)
	}
	w.click("New job")
	w.until("New backup job", true)
	w.click("Chosen guests")
	w.until("Choose at least one guest", true)
	w.click("Cancel")
	w.until("New backup job", false)

	w.click("Connections")
	w.until("not checked", true)
	second := servertest.NewCluster(t)
	w.click("Add a server")
	w.fill("Name", "second")
	w.fill("Address", second.URL)
	w.fill("API token", harness.PVEToken)
	w.picture("connect")
	w.click("Add")
	w.until("Trust this certificate?", true)
	w.picture("confirm")
	if sent := second.Calls(); len(sent) > 0 {
		t.Errorf("sent before the certificate was confirmed: %q", sent)
	}
	w.click("Trust it and add")
	w.until("“second” is added", true)
	w.until(second.URL, true)
	w.click("second")
	w.click("Check")
	w.until("Rights of the token", true)
	w.picture("check")
	w.click("Close")
	w.click("Remove")
	w.until("Remove “second”?", true)
	w.picture("connections")
	w.click("Go on")
	w.until("“second” is removed", true)
	w.until(second.URL, false)

	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}

	// The next run is signed in, and stays so until the session ends.
	next := open(t, vault)
	next.until("1 of 1", true) // dns is deleted
	w.click("Sign out")
	w.until("Password", true)
	if !w.closed {
		t.Error("the screens and shells stayed open after the sign-out")
	}
	next.click("Refresh")
	next.until("Your session has ended", true)
	if strings.Contains(vault.text(), "session-token") {
		t.Error("a session that is over was kept")
	}

	// A wrong password says so, and the right one works.
	next.fill("Password", "nope")
	next.click("Sign in")
	next.until("Invalid credentials", true)
	next.picture("signin")
}

func TestSSO(t *testing.T) {
	server, idp := servertest.Start(t), harness.NewIdP(t)
	w := open(t, &keeper{})
	w.until("Connect to ProxCenter", true)
	w.fill("Server", server.URL)
	w.click("Connect")
	w.until("Trust this certificate?", true)
	w.click("Trust it")
	w.until("Set up ProxCenter", true)
	w.fill("Setup token", servertest.SetupToken)
	w.fill("Name", "Ada")
	w.fill("Email", "ada@example.test")
	w.fill("Password", password)
	w.click("Create administrator")
	w.until("Guests running", true)
	if _, err := client.Send[any](t.Context(), w.app.client, http.MethodPut, "/api/v1/auth/oidc", map[string]any{"enabled": true, "provider_name": "Lab SSO", "issuer_url": idp.URL,
		"client_id": harness.IdPClient, "client_secret": harness.IdPSecret, "auto_provision": true, "default_role": "viewer", "show_local_login": false}); err != nil {
		t.Fatal(err)
	}
	w.click("Sign out")
	w.until("Other server", true)
	w.click("Other server")
	w.click("Connect")
	w.until("Sign in with Lab SSO", true)
	w.until("Password", false)
	w.picture("sso")

	// Closing the window leaves the user where they were.
	w.signIn = func(_ string, _ func(string) bool, done func(string)) { done("") }
	w.click("Sign in with Lab SSO")
	w.until("Sign in with Lab SSO", true)
	came := false
	w.signIn = func(address string, arrived func(string) bool, done func(string)) {
		code, state := idp.Authorize(t, address, harness.Login{Claims: map[string]any{"sub": "eve", "email": "eve@example.test", "email_verified": true, "name": "Eve"}})
		back := server.URL + "/api/auth/callback/oidc?code=" + code + "&state=" + state
		if came = arrived(back) && !arrived(address); !came {
			t.Errorf("%s is not the way back", back)
		}
		done(back)
	}
	for end := time.Now().Add(20 * time.Second); !came && time.Now().Before(end); w.Frame() {
		_ = w.Click("Sign in with Lab SSO") // it is off until the first try is over
		time.Sleep(5 * time.Millisecond)
	}
	w.until("Eve", true)
	w.until("Guests running", true)
}

func TestChangedCertificate(t *testing.T) {
	server := servertest.Start(t)
	vault := &keeper{raw: []byte(`{"server":"` + server.URL + `","fingerprint":"00ff","cookies":[{"Name":"a","Value":"b"}]}`)}
	w := open(t, vault)
	w.until("not the certificate you trusted before", true)
	w.click("Cancel")
	w.until("Connect to ProxCenter", true)
}

func TestNoServer(t *testing.T) {
	w := open(t, &keeper{raw: []byte(`{"server":"http://127.0.0.1:1"}`)})
	w.until("Connect to ProxCenter", true)
	w.until("connection refused", true)
	w.until("Without https", true)
}

func TestMay(t *testing.T) {
	row := func(kind, status string, template bool) Row {
		return Row{Guest: client.Guest{Kind: kind, Status: status, Template: template}}
	}
	for _, c := range []struct {
		row  Row
		want string
	}{
		{row("qemu", "running", false), "shutdown reboot stop reset"},
		{row("lxc", "running", false), "shutdown reboot stop"},
		{row("qemu", "stopped", false), "start"},
		{row("qemu", "paused", false), "stop"},
		{row("qemu", "stopped", true), ""},
		{row("qemu", "unknown", false), ""},
	} {
		var got []string
		for _, action := range []string{client.Start, client.Shutdown, client.Reboot, client.Stop, client.Reset} {
			if may(c.row, action) {
				got = append(got, action)
			}
		}
		if all := strings.Join(got, " "); all != c.want {
			t.Errorf("%s %s: %q, want %q", c.row.Kind, c.row.Status, all, c.want)
		}
	}
}

func TestUnchanged(t *testing.T) {
	j := &client.Job{Storage: "local", Schedule: "01:00", Mode: "snapshot", Selects: "all", Excluded: []string{"2", "1"}, Keep: client.Keep{"last": "3"}, Enabled: true}
	same := func() map[string]any {
		return map[string]any{"storage": "local", "schedule": "01:00", "mode": "snapshot", "comment": "", "enabled": true, "selectionMode": "all", "excludedVmids": []string{"1", "2"}, "keepLast": "3"}
	}
	body := same()
	if unchanged(body, j, client.Keep{"last": "3"}); len(body) > 0 {
		t.Errorf("sent without a change: %v", body)
	}
	body = same()
	body["excludedVmids"] = []string{"1"}
	if unchanged(body, j, client.Keep{"last": "3"}); len(body) != 2 || body["selectionMode"] != "all" {
		t.Errorf("a guest that is backed up again sends %v", body)
	}
}

func TestWithPort(t *testing.T) {
	for in, want := range map[string]string{
		"pve1.example.com":        "https://pve1.example.com:8006",
		" https://pve1:443/ ":     "https://pve1:443",
		"https://proxy/cluster-a": "https://proxy/cluster-a",
		"[fd00::1]":               "https://[fd00::1]:8006",
	} {
		if got := withPort(in, 0); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := withPort("backup", 1); got != "https://backup:8007" {
		t.Error(got)
	}
}

func TestFacts(t *testing.T) {
	got := strings.Join(facts(client.Deed{Email: "ada@example.test", Status: "failure", Error: "no", Details: `{"node":"pve1","n":2}`}), "|")
	if want := "Time: –|Who: ada@example.test|Result: failure|Error: no|n: 2|node: pve1"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

func TestWords(t *testing.T) {
	for got, want := range map[string]string{
		size(0): "0 B", size(1536): "1.5 KB", size(4 << 30): "4 GB", size(3 << 40): "3 TB",
		since(0): "–", since(120): "2 min", since(7200): "2 h", since(864000): "10 days",
		percent(0.123, "running"): "12.3 %", percent(0.5, "stopped"): "–", spaced("00ffa1"): "00:FF:A1",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

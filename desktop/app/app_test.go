package app

import (
	"errors"
	"image/png"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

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
	t      *testing.T
	opened []string
	app    *App
}

func open(t *testing.T, vault Vault) *window {
	t.Helper()
	w := &window{t: t}
	w.app = New(Host{Vault: vault, ClosePages: func() { w.opened = nil }, OpenPage: func(p Page) error {
		if len(p.Cookies) == 0 || p.Fingerprint == "" {
			return errors.New("the page would not sign in")
		}
		w.opened = append(w.opened, p.Address)
		return nil
	}})
	w.Tester = ui.NewTester(w.app.View, 1100, 700)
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
	server, pve, vault := servertest.Start(t), harness.NewPVE(t), &keeper{}
	for _, action := range []string{"shutdown", "stop"} {
		pve.Answer("POST /nodes/pve1/qemu/100/status/"+action, "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:qm"+action+":100:root@pam!harness:")
	}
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

	_, err := client.Send[any](t.Context(), w.app.client, http.MethodPost, "/api/v1/connections",
		map[string]any{"name": "lab", "type": "pve", "baseUrl": pve.URL, "insecureTLS": true, "apiToken": harness.PVEToken})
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
	w.until("web: is shutting down", true)
	if sent := changes(); len(sent) != 1 || !strings.Contains(sent[0], "/nodes/pve1/qemu/100/status/shutdown") {
		t.Errorf("sent %q", sent)
	}

	w.fill("Search guests", "infra pve2")
	w.until("web", false)
	if !w.HasText("dns") {
		t.Errorf("the search hides the guest it names: %q", w.Texts())
	}
	w.click("Nodes")
	w.until("pve2", true)
	w.picture("nodes")
	w.click("More pages")
	w.click("Topology")
	if !slices.Equal(w.opened, []string{server.URL + "/infrastructure/topology"}) {
		t.Errorf("opened %q", w.opened)
	}
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}

	// The next run is signed in, and stays so until the session ends.
	next := open(t, vault)
	next.until("1 of 2", true)
	w.click("Sign out")
	w.until("Password", true)
	if len(w.opened) > 0 {
		t.Error("the web pages stayed open after the sign-out")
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

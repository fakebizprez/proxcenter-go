package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// A guest is made once, with one number, although the answers get lost.
func TestSendOnce(t *testing.T) {
	way := servertest.NewShaky(t, servertest.Start(t))
	c, ctx := trusted(t, way.Server), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	pve := lab.New(t, "pve1", nil)
	made, err := Send[data[struct{ ID string }]](ctx, c, http.MethodPost, "/api/v1/connections", pve.Connection("lab"))
	if err != nil {
		t.Fatal(err)
	}
	id := made.Data.ID
	pve.Library("files", "import/house.qcow2")
	if err := c.SaveImage(ctx, OwnImage{Name: "House", Vendor: "us", Version: "1", Arch: "amd64", Format: "qcow2", Source: FromVolume, Volume: "files:import/house.qcow2", Cluster: id, Node: "pve1",
		Disk: "4G", LeastMemory: 512, Memory: 512, LeastCores: 1, Cores: 1, OSType: "l26"}); err != nil {
		t.Fatal(err)
	}
	images, err := c.Images(ctx)
	if err != nil {
		t.Fatal(err)
	}
	house := images[slices.IndexFunc(images, func(v Image) bool { return v.Own })].ID

	// each checks that one request came several times for each guest, the same
	// each time, and that every guest has a key of its own.
	each := func(what string, guests, times int) {
		t.Helper()
		sent := way.Sent()
		once, keys := slices.Compact(slices.Clone(sent)), map[string]bool{}
		for _, s := range once {
			key, _, _ := strings.Cut(s, " ")
			keys[key] = key != ""
		}
		if len(sent) != times || len(once) != guests || len(keys) != guests || keys[""] {
			t.Errorf("%s: %d requests, %d different ones with %d keys: %q", what, len(sent), len(once), len(keys), sent)
		}
	}
	there := func(what string, want ...int) {
		t.Helper()
		if got := pve.Numbers(); !slices.Equal(got, want) {
			t.Errorf("%s: the guests are %v, want %v", what, got, want)
		}
	}
	var told []string
	tells := func() *Once {
		told = nil
		return c.Once(func(what string) { told = append(told, what) })
	}
	plan := Plan{Cluster: id, Node: "pve1", Kind: "qemu", Name: "web", Cores: 1, Memory: 512, Disk: 4, Storage: "disks"}

	way.Loses("/guests/qemu/pve1", 2, false)
	o := tells()
	if number, err := c.Create(ctx, o, plan); err != nil || number != 100 {
		t.Errorf("made %d: %v", number, err)
	}
	each("a creation", 1, 3)
	there("a creation", 100)
	if !slices.Equal(told, []string{"guest 100 “web”"}) {
		t.Errorf("told %q", told)
	}
	// Whoever asks for the same thing again gets the same thing, such as with a
	// second click.
	if number, err := c.Create(ctx, o, plan); err != nil || number != 100 {
		t.Errorf("asked again: %d: %v", number, err)
	}
	there("asked again", 100)

	way.Loses("/guests/qemu/pve1", 1, true)
	if number, err := c.Create(ctx, tells(), plan); err != nil || number != 101 {
		t.Errorf("made %d behind a proxy that gives up: %v", number, err)
	}
	each("a page of a proxy", 1, 2)
	there("a page of a proxy", 100, 101)

	way.Loses("/clone", 1, false)
	if number, err := c.Clone(ctx, tells(), Ref{id, "qemu", "pve1", 100}, "copy", true); err != nil || number != 102 {
		t.Errorf("copied as %d: %v", number, err)
	}
	each("a copy", 1, 2)
	there("a copy", 100, 101, 102)

	way.Loses("/templates/deploy", 1, false)
	order := Order{Cluster: id, Node: "pve1", Image: house, Storage: "disks", Hardware: Hardware{Cores: 1, Sockets: 1, Memory: 512, Disk: "4G", Bridge: "vmbr0"}, First: FirstStart{User: "ada", Keys: "ssh-ed25519 AAAA ada"}}
	first, second := order, order
	first.Name, second.Name = "shop-1", "shop-2"
	numbers, err := c.Deploy(ctx, tells(), first, second)
	if err != nil || !slices.Equal(numbers, []int{103, 104}) {
		t.Errorf("made %v from an image: %v", numbers, err)
	}
	each("from an image", 2, 3)
	for _, d := range finished(t, c, 2) {
		if d.Error != "" {
			t.Errorf("%s: %s", d.Name, d.Error)
		}
	}
	there("from an image", 100, 101, 102, 103, 104)

	way.Loses("/backup-jobs", 1, true)
	job := map[string]any{"storage": "files", "schedule": "02:30", "selectionMode": "all", "enabled": true, "comment": "Nightly"}
	if err := c.AddJob(ctx, tells(), id, job); err != nil {
		t.Errorf("a backup job: %v", err)
	}
	each("a backup job", 1, 2)
	if jobs, missing, err := c.Jobs(ctx); err != nil || len(missing) > 0 || len(jobs) != 1 || jobs[0].Comment != "Nightly" {
		t.Errorf("the backup jobs are %+v %v %v", jobs, missing, err)
	}
	if !slices.Equal(told, []string{"the backup job “Nightly”"}) {
		t.Errorf("told %q", told)
	}

	// Two clicks at the same time.
	way.Loses("/guests/qemu/pve1", 0, false)
	o = tells()
	var both sync.WaitGroup
	for range 2 {
		both.Go(func() {
			if number, err := c.Create(ctx, o, plan); err != nil || number != 105 {
				t.Errorf("one of two clicks: %d: %v", number, err)
			}
		})
	}
	both.Wait()
	there("two clicks", 100, 101, 102, 103, 104, 105)

	// The answers stay away. Then the message names what to look for.
	way.Loses("/guests/qemu/pve1", 99, false)
	c.patience = 3 * time.Second
	_, err = c.Create(ctx, tells(), plan)
	var unsure *Unsure
	if !errors.As(err, &unsure) || err.Error() != "Nobody knows whether guest 106 “web” was made. Look whether it is there before you make it again." {
		t.Errorf("no answer at all: %v", err)
	}
	if len(way.Sent()) < 2 {
		t.Errorf("asked %d times", len(way.Sent()))
	}
	there("no answer at all", 100, 101, 102, 103, 104, 105, 106)
}

// What a client does depends on what it is told, and on whether something may
// have been done before.
func TestSendOnceAnswers(t *testing.T) {
	const (
		running = `409 {"error":"The first request with this key still runs.","code":"ONCE_RUNNING"}`
		nobody  = `409 {"error":"Nobody knows whether guest 100 was made. Look whether it is there. Ask again with a new key only if it is not.","code":"ONCE_UNKNOWN","look":{"kind":"guest","id":"100"}}`
		unsure  = "Nobody knows whether guest 100 “web” was made. Look whether it is there before you make it again."
	)
	for name, tt := range map[string]struct {
		answers []string // "" is a connection that breaks. The last one stays
		asked   int
		want    string // the error, or ""
		sure    bool
	}{
		"done":                       {[]string{`200 {"data":"UPID"}`}, 1, "", true},
		"lost":                       {[]string{"", `200 {"data":"UPID"}`}, 2, "", true},
		"still runs":                 {[]string{"", running, running, `200 {"data":"UPID"}`}, 4, "", true},
		"refused":                    {[]string{`400 {"error":"The number 100 is taken"}`}, 1, "The number 100 is taken", true},
		"refused after a loss":       {[]string{"", `400+ {"error":"The number 100 is taken"}`}, 2, "The number 100 is taken", true},
		"the key was not looked at":  {[]string{"", `429 {"error":"Too many requests"}`}, 2, unsure + " The server said: Too many requests", false},
		"the right is gone":          {[]string{"", `403+ {"error":"Permission denied"}`}, 2, unsure + " The server said: Permission denied", false},
		"the route does not know":    {[]string{`500+ {"error":"The storage does not answer","code":"ONCE_UNKNOWN"}`}, 1, unsure + " The server said: The storage does not answer", false},
		"nobody knows":               {[]string{"", nobody}, 2, unsure, false},
		"the key was not stored":     {[]string{`503 {"error":"The key cannot be checked","code":"ONCE_NOT_STORED"}`, `200 {"data":"UPID"}`}, 2, "", true},
		"trouble of the server":      {[]string{`500 {"error":"Internal server error"}`}, 1, "Internal server error", true},
		"that trouble after a loss":  {[]string{"", `500 {"error":"Internal server error"}`, `200 {"data":"UPID"}`}, 3, "", true},
		"a proxy without a server":   {[]string{`502 <html>Bad Gateway</html>`, `200 {"data":"UPID"}`}, 2, "", true},
		"something else than a JSON": {[]string{`200 <html>Sign in to the hotel</html>`}, 1, unsure, false},
		"that after a loss":          {[]string{"", `200 <html>Sign in to the hotel</html>`}, 2, unsure, false},
		"an error that breaks off":   {[]string{`500+ {"error":"The storage does not answer","code":"ONCE_UNKNOWN"~`, nobody}, 2, unsure, false},
		"one without its end":        {[]string{`500+ {"error":"The storage does not answer","code":"ONCE_UNK`, nobody}, 2, unsure, false},
		"one that nobody knows of":   {[]string{"", `409 {"error":"Nobody knows whether guest 100 was made.","code":"ONCE_UNKNOWN"~`, nobody}, 3, unsure, false},
		"a proxy that waited":        {[]string{`524 <html>A timeout occurred</html>`, nobody}, 2, unsure, false},
		"a proxy with trouble":       {[]string{`500 <html>Internal Server Error</html>`, `200 {"data":"UPID"}`}, 2, "", true},
		"a proxy that lets nobody":   {[]string{`403 <html>Forbidden</html>`}, 1, "the server answered 403", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var asked int
			keys := map[string]bool{}
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				answer := tt.answers[min(asked, len(tt.answers)-1)]
				asked++
				keys[r.Header.Get("Idempotency-Key")+string(body)] = true
				mu.Unlock()
				if answer == "" {
					panic(http.ErrAbortHandler)
				}
				status, text, _ := strings.Cut(answer, " ")
				if of, counted := strings.CutSuffix(status, "+"); counted {
					status = of
					w.Header().Set("Idempotency-Replayed", "false")
				}
				var code int
				_, _ = fmt.Sscan(status, &code)
				if strings.Contains(text, "RUNNING") {
					w.Header().Set("Retry-After", "1")
				}
				text, breaks := strings.CutSuffix(text, "~")
				if breaks {
					w.Header().Set("Content-Length", strconv.Itoa(len(text)+1))
				}
				w.WriteHeader(code)
				_, _ = io.WriteString(w, text)
				if breaks {
					_ = http.NewResponseController(w).Flush()
					panic(http.ErrAbortHandler)
				}
			}))
			defer s.Close()
			s.Config.SetKeepAlivesEnabled(false) // on a connection that was used before, Go itself sends a request again
			c, err := New(s.URL, "")
			if err != nil {
				t.Fatal(err)
			}
			out, err := SendOnce[data[string]](t.Context(), c, c.Once(nil), "guest 100 “web”", "/make", map[string]any{"vmid": 100})
			var no *Unsure
			switch {
			case tt.want == "" && (err != nil || out.Data != "UPID"):
				t.Errorf("got %+v %v", out, err)
			case tt.want != "" && (err == nil || !strings.HasPrefix(err.Error(), tt.want) || errors.As(err, &no) == tt.sure):
				t.Errorf("got %v, want %s", err, tt.want)
			}
			mu.Lock()
			defer mu.Unlock()
			if asked != tt.asked || len(keys) != 1 {
				t.Errorf("asked %d times, want %d, with %v", asked, tt.asked, keys)
			}
		})
	}
	t.Run("nobody is there", func(t *testing.T) {
		s := httptest.NewServer(nil)
		s.Close()
		c, err := New(s.URL, "")
		if err != nil {
			t.Fatal(err)
		}
		begun := time.Now()
		_, err = SendOnce[any](t.Context(), c, c.Once(nil), "guest 100", "/make", json.RawMessage(`{}`))
		if err == nil || errors.As(err, new(*Unsure)) || time.Since(begun) > time.Second {
			t.Errorf("nothing was sent, and it says %v after %s", err, time.Since(begun))
		}
	})
	t.Run("the caller leaves", func(t *testing.T) {
		s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
		defer s.Close()
		c, err := New(s.URL, "")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		_, err = SendOnce[any](ctx, c, c.Once(func(string) { cancel() }), "guest 100", "/make", nil)
		if !errors.As(err, new(*Unsure)) {
			t.Errorf("it may be there, and it says %v", err)
		}
	})
}

// What somebody asked for is asked again only for them, and only in their tenant.
// For anybody else the server does not know the key, and would make it anew.
func TestSendOnceForOne(t *testing.T) {
	way := servertest.NewShaky(t, servertest.Start(t))
	c, ctx := trusted(t, way.Server), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	ada := func() {
		t.Helper()
		if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
			t.Fatal(err)
		}
	}
	ada()
	pve := lab.New(t, "pve1", nil)
	made, err := Send[data[struct{ ID string }]](ctx, c, http.MethodPost, "/api/v1/connections", pve.Connection("lab"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AddAccount(ctx, "Bob", "bob@example.test", password); err != nil {
		t.Fatal(err)
	}
	all, err := c.Accounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.GiveRole(ctx, all[slices.IndexFunc(all, func(v Account) bool { return v.Email == "bob@example.test" })].ID, "role_vm_admin", Everywhere, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.SaveTenant(ctx, Tenant{Name: "Acme", Slug: "acme", Kind: Datacenters}); err != nil {
		t.Fatal(err)
	}
	acme := theTenant(ctx, t, c, "acme").ID
	plan := Plan{Cluster: made.Data.ID, Node: "pve1", Kind: "qemu", Name: "web", Cores: 1, Memory: 512, Disk: 4, Storage: "disks"}

	number := 100
	for name, next := range map[string]func() error{
		"somebody else signs in": func() error {
			if err := c.SignOut(ctx); err != nil {
				return err
			}
			_, err := c.SignIn(ctx, "bob@example.test", password, "")
			return err
		},
		"the session is given up": func() error { c.EndTurn(); return nil },
		"another tenant":          func() error { return c.WorkIn(ctx, acme) },
	} {
		way.Loses("/guests/qemu/pve1", 1, true)
		var did error
		once := c.Once(func(string) { did = next() })
		_, err := c.Create(ctx, once, plan)
		if did != nil {
			t.Fatalf("%s: %v", name, did)
		}
		if want := fmt.Sprintf("Nobody knows whether guest %d “web” was made. Look whether it is there before you make it again.", number); !errors.As(err, new(*Unsure)) || err.Error() != want {
			t.Errorf("%s: %v, want %s", name, err, want)
		}
		if n := len(way.Sent()); n != 1 {
			t.Errorf("%s: asked %d times", name, n)
		}
		// Neither does what was not asked yet begin in the next one's name.
		if _, err := c.Create(ctx, once, plan); err == nil || errors.As(err, new(*Unsure)) || !strings.Contains(err.Error(), "the server was not asked") {
			t.Errorf("%s: asked anew: %v", name, err)
		}
		if n := len(way.Sent()); n != 1 {
			t.Errorf("%s: asked anew, %d times", name, n)
		}
		ada()
		if err := c.WorkIn(ctx, Provider); err != nil {
			t.Fatal(err)
		}
		if got := len(pve.Numbers()); got != number-99 {
			t.Errorf("%s: the guests are %v", name, pve.Numbers())
		}
		number++
	}
	// Moving to the server that is in charge now is no other turn: see
	// TestTheServerInChargeChanges.
	if made, err := c.Create(ctx, c.Once(nil), plan); err != nil || made != number {
		t.Errorf("afterwards: %d %v", made, err)
	}
}

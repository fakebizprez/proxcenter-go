package client

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/standby"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestTheServerInChargeChanges(t *testing.T) {
	real, db := servertest.StartDB(t)
	c, ctx := trusted(t, real), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	// Two front doors of one server. Only one is in charge.
	var charge atomic.Int32
	var falls atomic.Pointer[string] // the path whose answer the first one takes along as it stops
	var doors [2]*httptest.Server
	for i := range doors {
		doors[i] = servertest.Front(t, real, func(w http.ResponseWriter, r *http.Request, on http.Handler) {
			switch path := falls.Load(); {
			case int(charge.Load()) != i:
				standby.Answer(w, r)
			case path != nil && r.URL.Path == *path:
				falls.Store(nil)
				defer charge.Store(int32(1 - i))
				servertest.Lose(r, on)
			default:
				on.ServeHTTP(w, r)
			}
		})
	}
	var no *Untrusted
	stranger, err := New(doors[0].URL, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = stranger.Options(ctx); !errors.As(err, &no) {
		t.Fatal(err)
	}
	app, err := New(doors[0].URL, no.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	app.Restore(c.Cookies())
	app.Others([]string{doors[0].URL, doors[1].URL, "http://plain.example.test", "nonsense"})
	if len(app.known) != 2 {
		t.Errorf("it knows %v", app.known)
	}
	if _, err := db.Exec(ctx, `INSERT INTO servers (name, holder, address, version, started, beat) VALUES ('one', 'h', 'https://one.example.test', '1', now(), now()), ('old', 'x', '', '1', now(), now() - interval '1 hour')`); err != nil {
		t.Fatal(err)
	}
	look := func(at int) {
		t.Helper()
		if all, err := app.Servers(ctx); err != nil || len(all) != 2 || app.Server() != doors[at].URL {
			t.Errorf("at %s: %+v %v", app.Server(), all, err)
		}
	}
	look(0)
	charge.Store(1)
	look(1)
	// A change goes along too, since the first server did not take it.
	charge.Store(0)
	if err := app.ForgetServer(ctx, "old"); err != nil || app.Server() != doors[0].URL {
		t.Error(app.Server(), err)
	}
	if all, err := app.ServerAddresses(ctx); err != nil || strings.Join(all, " ") != "https://one.example.test" {
		t.Error(all, err)
	}
	// The first server stops while it makes a guest. The second one knows the
	// request, and gives the answer of then.
	pve := lab.New(t, "pve1", nil)
	made, err := Send[data[struct{ ID string }]](ctx, c, http.MethodPost, "/api/v1/connections", pve.Connection("lab"))
	if err != nil {
		t.Fatal(err)
	}
	creation := "/api/v1/connections/" + made.Data.ID + "/guests/qemu/pve1"
	falls.Store(&creation)
	number, err := app.Create(ctx, app.Once(nil), Plan{Cluster: made.Data.ID, Node: "pve1", Kind: "qemu", Name: "web", Cores: 1, Memory: 512, Disk: 4, Storage: "disks"})
	if err != nil || number != 100 || app.Server() != doors[1].URL || falls.Load() != nil {
		t.Errorf("made %d at %s: %v", number, app.Server(), err)
	}
	if got := pve.Numbers(); !slices.Equal(got, []int{100}) {
		t.Errorf("the guests are %v", got)
	}
	// Without a key nobody can tell whether it is safe to ask the other one.
	poll := "/api/v1/inventory/poll"
	falls.Store(&poll)
	if _, err := Send[any](ctx, app, http.MethodPost, poll, nil); err == nil || app.Server() != doors[1].URL {
		t.Errorf("a change without a key was sent on to %s: %v", app.Server(), err)
	}
	if _, err := app.User(ctx); err != nil || app.Server() != doors[0].URL {
		t.Errorf("at %s: %v", app.Server(), err)
	}
	// The machine is gone.
	doors[0].Close()
	charge.Store(1)
	if u, err := app.User(ctx); err != nil || u == nil || app.Server() != doors[1].URL {
		t.Errorf("%+v %v at %s", u, err, app.Server())
	}
}

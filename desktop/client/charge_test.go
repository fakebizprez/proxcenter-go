package client

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/standby"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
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
	to, err := url.Parse(real.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(to)
	proxy.Transport = c.http.Transport
	// Two front doors of one server. Only one is in charge.
	var charge atomic.Int32
	var doors [2]*httptest.Server
	for i := range doors {
		doors[i] = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if int(charge.Load()) != i {
				standby.Answer(w, r)
				return
			}
			r.Host = to.Host
			proxy.ServeHTTP(w, r)
		}))
		t.Cleanup(doors[i].Close)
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
	// The machine is gone.
	doors[0].Close()
	charge.Store(1)
	if u, err := app.User(ctx); err != nil || u == nil || app.Server() != doors[1].URL {
		t.Errorf("%+v %v at %s", u, err, app.Server())
	}
}

package api

import (
	"errors"
	"net/http"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

func TestActing(t *testing.T) {
	k := testKit(t)
	k.Path("/api/v1/echo", map[string]Route{"GET": {Do: func(c *Call) error {
		if err := c.Can("connection.view", authz.Connection(c.R.URL.Query().Get("on"))); err != nil {
			return err
		}
		return c.JSON(http.StatusOK, map[string]string{"who": c.Caller.UserID})
	}}})
	c, err := k.Acting(t.Context(), "u1", "default")
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ Who string }
	if err := c.Read("/api/v1/echo?on=c1", &out); err != nil || out.Who != "u1" {
		t.Errorf("%v %v", out, err)
	}
	if err := c.Read("/api/v1/echo?on=c2", &out); !IsRefusal(err) {
		t.Errorf("another connection: %v", err)
	}
	if err := c.Read("/api/v1/nothing", &out); err == nil || IsRefusal(err) {
		t.Errorf("no route: %v", err)
	}
	c.Caller = principal.Principal{Kind: principal.Token, Tenant: "default", Permissions: []string{"connection.view"}, Connections: principal.Connections{All: true}}
	if err := c.Read("/api/v1/echo?on=c1", &out); !IsRefusal(err) {
		t.Errorf("a token: %v", err)
	}
	for _, who := range [][2]string{{"u1", "acme"}, {"nobody", "default"}, {"u1", "no tenant"}} {
		if _, err := k.Acting(t.Context(), who[0], who[1]); !errors.Is(err, ErrNobody) {
			t.Errorf("%v: %v", who, err)
		}
	}
	for _, sql := range []string{`UPDATE users SET enabled = false WHERE id = 'u1'`, `UPDATE users SET enabled = true, service_account = true WHERE id = 'u1'`} {
		if _, err := k.DB.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
		if _, err := k.Acting(t.Context(), "u1", "default"); !errors.Is(err, ErrNobody) {
			t.Errorf("after %s: %v", sql, err)
		}
	}
}

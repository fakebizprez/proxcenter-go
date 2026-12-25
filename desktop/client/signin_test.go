package client

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/signin/ldaptest"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

func TestSignInSettings(t *testing.T) {
	server := servertest.Start(t)
	c, ctx := trusted(t, server), t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password))
	_, err := c.SignIn(ctx, "ada@example.test", password, "")
	must(err)

	people, ca := ldaptest.New(t, true)
	d, err := c.Directory(ctx)
	must(err)
	if d.On || d.HasPassword || d.Filter == "" || d.Role != "role_viewer" || len(d.Mapping) != 0 {
		t.Errorf("a new server has %+v", d)
	}
	d.On, d.Address, d.Account, d.Password, d.Base, d.CA = true, people.Address(), "cn=reader,dc=example,dc=test", "read", "dc=example,dc=test", ca
	d.Mapping, d.NeedGroup, d.Allowed = []MappedGroup{{Group: "Admins", Role: "role_operator"}}, true, []string{"Admins"}
	found, err := c.TryDirectory(ctx, d, "eve")
	if err != nil || found == nil || found.Email != "eve@example.test" || !found.Allowed || found.Role != "role_operator" || len(found.Groups) != 1 {
		t.Errorf("found %+v %v", found, err)
	}
	if _, err := c.TryDirectory(ctx, d, "nobody"); err == nil {
		t.Error("found somebody who is not there")
	}
	must(c.SetDirectory(ctx, d))
	kept, err := c.Directory(ctx)
	must(err)
	d.Password, d.HasPassword, d.CA = "", true, strings.TrimSpace(ca)
	if !reflect.DeepEqual(kept, d) {
		t.Errorf("stored %+v\nwant   %+v", kept, d)
	}
	must(c.SetDirectory(ctx, kept)) // without the password
	if _, err := c.TryDirectory(ctx, kept, ""); err != nil {
		t.Errorf("with the stored password: %v", err)
	}
	other := trusted(t, server)
	if o, err := other.Options(ctx); err != nil || !o.LDAP {
		t.Errorf("ways to sign in %+v %v", o, err)
	}
	if u, err := other.SignInDirectory(ctx, "eve", "eve-secret", ""); err != nil || u.Email != "eve@example.test" {
		t.Errorf("signed in as %+v %v", u, err)
	}
	if _, err := trusted(t, server).SignInDirectory(ctx, "eve", "wrong", ""); err == nil || errors.Is(err, ErrCode) {
		t.Errorf("a wrong password: %v", err)
	}
	if err := other.SetDirectory(ctx, kept); err == nil {
		t.Error("an operator changes who may sign in")
	}

	v, err := c.ProviderSSO(ctx)
	must(err)
	if v.On || !v.Local || v.HasSecret || v.Back == "" || !slices.Contains(v.Places, WhereMapped{Tenant: "default", Name: v.Places[0].Name}) {
		t.Errorf("a new server has %+v", v)
	}
	v.On, v.Name, v.Issuer, v.ClientID, v.Secret = true, "Work", "http://127.0.0.1:1", "proxcenter", "sso-secret"
	v.Mapping, v.NeedGroup, v.Strategy = []MappedGroup{{Group: "ops", Tenant: "default", Role: "role_operator"}}, true, AllRows
	must(c.SetProviderSSO(ctx, v))
	again, err := c.ProviderSSO(ctx)
	must(err)
	if !again.On || again.Name != "Work" || !again.HasSecret || again.Secret != "" || !again.NeedGroup || again.Strategy != AllRows || !slices.Equal(again.Mapping, v.Mapping) {
		t.Errorf("stored %+v", again)
	}
	if err := c.TryProviderSSO(ctx, again); err == nil {
		t.Error("a provider that is not there answers")
	}
	if err := c.SetProviderSSO(ctx, ProviderSSO{}); err == nil {
		t.Error("settings that were never read are saved")
	}
}

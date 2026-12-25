package client

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// memberOf makes a user who only belongs to a tenant, and signs them in.
func memberOf(t *testing.T, c *Client, tenant Tenant, email, role string) *Client {
	t.Helper()
	ctx := t.Context()
	if err := c.AddAccount(ctx, "", email, password); err != nil {
		t.Fatal(err)
	}
	all, err := c.Accounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(all, func(v Account) bool { return v.Email == email })
	if at < 0 {
		t.Fatalf("%s is not in %+v", email, all)
	}
	if err := c.AddMember(ctx, tenant, all[at].ID, role, true); err != nil {
		t.Fatal(err)
	}
	other := *c
	fresh, err := New(c.Server(), "")
	if err != nil {
		t.Fatal(err)
	}
	other.jar = fresh.jar
	own := *c.http
	own.Jar = fresh.jar
	other.http = &own
	if _, err := other.SignIn(ctx, email, password, ""); err != nil {
		t.Fatal(err)
	}
	return &other
}

// theTenant returns a tenant by its short name.
func theTenant(ctx context.Context, t *testing.T, c *Client, slug string) Tenant {
	t.Helper()
	all, err := c.Tenants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, one := range all {
		if one.Slug == slug {
			return one
		}
	}
	t.Fatalf("no tenant %s in %+v", slug, all)
	return Tenant{}
}

// refusedWith checks that the server refused something.
func refusedWith(t *testing.T, err error, status int, words string) {
	t.Helper()
	var no *Error
	if !errors.As(err, &no) || no.Status != status || !strings.Contains(no.Message, words) {
		t.Errorf("%v, want %d with %q", err, status, words)
	}
}

func TestTenants(t *testing.T) {
	c, _, _ := signedIn(t)
	ctx := t.Context()
	low, high := 1000, 1999
	if err := c.SaveTenant(ctx, Tenant{Name: "Acme", Slug: "acme", Kind: Datacenters, First: &low, Last: &high, Description: "First customer"}); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, c.SaveTenant(ctx, Tenant{Name: "Other", Slug: "acme", Kind: Datacenters}), http.StatusConflict, "slug already exists")
	refusedWith(t, c.SaveTenant(ctx, Tenant{Name: "Other", Slug: "other", Kind: Datacenters, First: &low, Last: &high}), http.StatusConflict, "overlaps")
	acme := theTenant(ctx, t, c, "acme")
	if acme.Kind != Datacenters || !acme.Enabled || acme.Tokens || acme.Catalog || acme.First == nil || *acme.First != low || acme.Created.IsZero() {
		t.Errorf("tenant %+v", acme)
	}
	acme.Name, acme.Tokens, acme.First, acme.Last = "Acme Inc", true, nil, nil
	if err := c.SaveTenant(ctx, acme); err != nil {
		t.Fatal(err)
	}
	if v := theTenant(ctx, t, c, "acme"); v.Name != "Acme Inc" || !v.Tokens || v.First != nil || v.Description != "First customer" {
		t.Errorf("changed %+v", v)
	}
	provider := theTenant(ctx, t, c, "default")
	if provider.Kind != "" || provider.ID != Provider {
		t.Errorf("the provider is %+v", provider)
	}
	refusedWith(t, c.DeleteTenant(ctx, provider), http.StatusBadRequest, "default tenant")
	refusedWith(t, c.EnableTenant(ctx, provider, false), http.StatusBadRequest, "default tenant")
	if err := c.SaveTenant(ctx, provider); err != nil {
		t.Errorf("the provider cannot be saved: %v", err)
	}

	bob := memberOf(t, c, acme, "bob@example.test", "")
	members, err := c.Members(ctx, acme)
	if err != nil || len(members) != 2 {
		t.Fatalf("members %+v %v", members, err)
	}
	at := slices.IndexFunc(members, func(m Member) bool { return m.Email == "bob@example.test" })
	if m := members[at]; !m.Home || m.Super || len(m.Roles) != 1 || m.Joined.IsZero() {
		t.Errorf("Bob is %+v", m)
	}
	if h, err := c.Held(ctx); err != nil || !h.Has("admin.tenants") {
		t.Errorf("Ada holds %+v %v", h, err)
	}
	if h, err := bob.Held(ctx); err != nil || h.Has("admin.tenants", "admin.tenants.view") {
		t.Errorf("Bob holds %+v %v", h, err)
	}
	_, err = bob.Tenants(ctx)
	refusedWith(t, err, http.StatusForbidden, "")
	refusedWith(t, bob.DeleteTenant(ctx, acme), http.StatusForbidden, "")
	refusedWith(t, c.RemoveMember(ctx, acme, members[1-at].ID), http.StatusForbidden, "Super admins")

	if err := c.EnableTenant(ctx, acme, false); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Held(ctx); !SignedOut(err) {
		t.Errorf("Bob still works in a tenant that is paused: %v", err)
	}
	if err := c.EnableTenant(ctx, acme, true); err != nil {
		t.Fatal(err)
	}
	if err := c.RemoveMember(ctx, acme, members[at].ID); err != nil {
		t.Error(err)
	}
	if err := c.DeleteTenant(ctx, acme); err != nil {
		t.Error(err)
	}
	refusedWith(t, c.DeleteTenant(ctx, acme), http.StatusNotFound, "not found")
}

func TestTenantSSO(t *testing.T) {
	c, _, _ := signedIn(t)
	ctx := t.Context()
	if err := c.SaveTenant(ctx, Tenant{Name: "Acme", Slug: "acme", Kind: Datacenters}); err != nil {
		t.Fatal(err)
	}
	acme := theTenant(ctx, t, c, "acme")
	v, err := c.SSO(ctx, acme)
	if err != nil || v.Configured || v.DefaultRole == "" || len(v.Roles) == 0 || !strings.HasSuffix(v.Callback, "/api/auth/callback/oidc-"+acme.ID) || !strings.HasSuffix(v.Login, "/login/acme") {
		t.Fatalf("%+v %v", v, err)
	}
	v.Enabled, v.Name, v.Issuer, v.ClientID, v.Domains = true, "Acme SSO", "http://10.0.0.5/realms/acme", "proxcenter", []string{"acme.example"}
	v.Mapping, v.ProxyBypass = []GroupRole{{Group: "admins", Role: "role_tenant_admin"}}, "intranet.example"
	refusedWith(t, c.SaveSSO(ctx, acme, v, "hush"), http.StatusBadRequest, "public address")
	v.Trusted = true
	if err := c.SaveSSO(ctx, acme, v, "hush"); err != nil {
		t.Fatal(err)
	}
	got, err := c.SSO(ctx, acme)
	if err != nil || !got.Configured || !got.HasSecret || got.Name != "Acme SSO" || !got.Trusted || got.ProxyBypass != "intranet.example" || !slices.Equal(got.Domains, v.Domains) ||
		len(got.Mapping) != 1 || got.Mapping[0] != (GroupRole{Group: "admins", Tenant: acme.ID, Role: "role_tenant_admin"}) {
		t.Errorf("%+v %v", got, err)
	}
	// The secret stays, but never goes to another address.
	got.Provision = false
	if err := c.SaveSSO(ctx, acme, got, ""); err != nil {
		t.Error(err)
	}
	got.Issuer = "http://10.0.0.6/realms/acme"
	refusedWith(t, c.SaveSSO(ctx, acme, got, ""), http.StatusBadRequest, "enter the client secret again")
	if err := c.DeleteSSO(ctx, acme); err != nil {
		t.Error(err)
	}
	if v, err := c.SSO(ctx, acme); err != nil || v.Configured {
		t.Errorf("%+v %v", v, err)
	}
}

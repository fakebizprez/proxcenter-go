package nodessh

import (
	"context"
	"log/slog"
	"testing"

	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// Another spelling of an address is the same host. Otherwise a tenant could
// forget the key of a provider's node, and a key Node stored is not found.
func TestAddressSpelling(t *testing.T) {
	db := pgtest.New(t)
	same(t, "host", hostOf("https://[2001:DB8:0:0::1]:8006"), "2001:db8::1")
	addConnection(t, db, "provider", "https://[2001:DB8:0:0::1]:8006")
	addConnection(t, db, "tenant", "https://msp.example:8006")
	addHost(t, db, "tenant", "x", "2001:db8::1", nil, nil)
	h := &HostKeys{DB: db, Log: slog.New(slog.DiscardHandler)}
	s, err := h.Scope(t.Context(), []string{"tenant"})
	if err != nil {
		t.Fatal(err)
	}
	same(t, "the provider's host", s.Allows("2001:db8::1"), false)
}

// Several nodes can share an address and differ only by the port a user set.
// When that setting cannot be read, the command could reach another node.
func TestResolverFailsWithoutTheSettings(t *testing.T) {
	db := pgtest.New(t)
	addConnection(t, db, "nat", "https://203.0.113.5:8006")
	addHost(t, db, "nat", "pve2", nil, "203.0.113.5", 2202)
	r := &Resolver{DB: db, LookupIPv4: func(context.Context, string) ([]string, error) { return []string{"203.0.113.5"}, nil }}
	c := Connection{ID: "nat", BaseURL: "https://203.0.113.5:8006"}
	exec1(t, db, `ALTER TABLE "ManagedHost" RENAME TO away`)
	if got, err := r.Endpoint(t.Context(), c, "pve2"); err == nil {
		t.Errorf("resolved to %v", got)
	}
	exec1(t, db, `ALTER TABLE away RENAME TO "ManagedHost"`)
	exec1(t, db, `UPDATE "ManagedHost" SET "sshPort" = NULL`)
	exec1(t, db, `ALTER TABLE "Connection" RENAME COLUMN "sshPort" TO away`)
	if got, err := r.Endpoint(t.Context(), c, "pve2"); err == nil {
		t.Errorf("resolved to %v", got)
	}
}

package balancers

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// dnsKind is what the DNS records that follow a balancer call it, see docs/tenant-dns.md. A
// balancer keeps its address as long as it is there, so only its deletion tells them.
const dnsKind = "balancer"

// findForDNS returns the public address of a balancer, and its name. Whoever deletes a
// balancer locks the address first, so that lock is enough.
func findForDNS(ctx context.Context, db authz.Querier, vdc, id string) (*netip.Addr, string, error) {
	var text, name string
	err := db.QueryRow(ctx, `SELECT i.address, b.name FROM balancers b JOIN public_ips i ON i.id = b.public_ip_id WHERE b.id = $1 AND b.vdc_id = $2
		AND i.vdc_id = b.vdc_id AND i.owner_kind = 'balancer' AND i.owner_id = b.id AND i.given_back_at IS NULL FOR SHARE OF i`, id, vdc).Scan(&text, &name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("read the address of a balancer: %w", err)
	}
	a, err := netip.ParseAddr(text)
	return &a, name, err
}

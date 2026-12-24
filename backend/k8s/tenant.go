package k8s

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// TenantGuard returns the check of addresses for a call to a server that the
// caller chose, such as a registry or a backup target. For a tenant it also
// refuses what is the provider's own: the networks ProxCenter stands in, and the
// hosts of all Proxmox connections. Other private networks stay allowed, because
// a tenant may have its own servers there.
func TenantGuard(c *api.Call) (Guard, error) {
	if c.Caller.Tenant == "default" {
		return Guard{}, nil
	}
	i := api.Shared(c.Kit, func() *infrastructure { return &infrastructure{} })
	own, err := i.read(c.Context(), c.DB)
	return Guard{Also: own}, err
}

type infrastructure struct {
	mu  sync.Mutex
	at  time.Time
	own func(netip.Addr) bool
}

func (i *infrastructure) read(ctx context.Context, db Querier) (func(netip.Addr) bool, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.own != nil && time.Since(i.at) < time.Minute {
		return i.own, nil
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var networks []netip.Prefix
	for _, a := range addresses {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			networks = append(networks, p.Masked())
		}
	}
	rows, err := db.Query(ctx, `SELECT DISTINCT "baseUrl" FROM "Connection"`)
	if err != nil {
		return nil, err
	}
	urls, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	hosts := resolveAll(ctx, urls)
	i.at, i.own = time.Now(), func(ip netip.Addr) bool {
		if hosts[ip] {
			return true
		}
		for _, n := range networks {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	return i.own, nil
}

// resolveAll returns the addresses behind some URLs. It leaves out a host nobody
// knows, which no connection reaches either.
func resolveAll(ctx context.Context, urls []string) map[netip.Addr]bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var mu sync.Mutex
	var all sync.WaitGroup
	out := map[netip.Addr]bool{}
	for _, raw := range urls {
		host := proxmox.Hostname(raw)
		if host == "" {
			continue
		}
		all.Go(func() {
			found, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			mu.Lock()
			defer mu.Unlock()
			for _, ip := range found {
				out[carried(ip)] = true
			}
		})
	}
	all.Wait()
	return out
}

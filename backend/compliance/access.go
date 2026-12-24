package compliance

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// area has the routes that need more than the database.
type area struct {
	*api.Kit
	collected *shelf[place, *evidence]
	audited   *shelf[clusterPlace, inspection]
	reports   *reports
}

// allow lets the caller look at how a connection is hardened. A tenant that
// only has virtual datacenters may not: the checks read the whole cluster and
// each node.
func allow(c *api.Call, connection string) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	if err := ownConnection(c, connection); err != nil {
		return err
	}
	return c.Can(permission, authz.Connection(connection))
}

// place is what a collection is kept under. The tenant is part of it, so one
// never sees what another collected.
type place struct {
	tenant, connection, node string
	ssh                      bool
}

// finder returns the function that reads a connection, or finds what was read
// a short while ago. The caller must have checked the rights of the user. The
// function needs no request, so a report can go on after its answer.
func (a *area) finder(c *api.Call, conn proxmox.Connection, node string, again bool) (func(context.Context) (kept[*evidence], error), error) {
	t := target{tenant: c.Caller.Tenant, conn: conn, node: node}
	if err := c.DB.QueryRow(c.Context(), `SELECT "sshEnabled" FROM "Connection" WHERE id = $1`, conn.ID).Scan(&t.ssh); err != nil {
		return nil, fmt.Errorf("read whether a connection has SSH: %w", err)
	}
	how, err := readCollection(c, c.DB)
	if err != nil {
		return nil, err
	}
	t.guests = how.GuestConcurrency
	keep := time.Duration(how.CacheMinutes) * time.Minute
	return func(ctx context.Context) (kept[*evidence], error) {
		return a.collected.get(ctx, place{t.tenant, conn.ID, node, t.ssh}, func(age time.Duration) bool { return !again && age < keep }, keep > 0,
			func(ctx context.Context) (*evidence, error) { return collect(ctx, a.Kit, t), nil })
	}, nil
}

func (a *area) evidenceOf(c *api.Call, conn proxmox.Connection, node string, again bool) (kept[*evidence], error) {
	find, err := a.finder(c, conn, node, again)
	if err != nil {
		return kept[*evidence]{}, err
	}
	return find(c.Context())
}

var errNoTarget = api.Refuse(http.StatusBadRequest, "connectionId required")

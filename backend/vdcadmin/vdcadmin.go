// Package vdcadmin has the virtual datacenters as the provider sees them: it
// makes, changes and deletes them with their pool, zone, networks and backup
// storage in Proxmox. Ported from legacy/frontend/src/lib/vdc/index.ts,
// transportOps.ts and pbsOrchestrator.ts, and app/api/v1/admin/vdcs.
//
// Intended differences from Node:
//
//   - A vDC is only deleted when its pool is known to be empty, and only after
//     its networks, its zone, its backup storage and its pool are gone from
//     Proxmox. Node goes on after any failure and forgets what is left.
//   - Everything is checked before the first change in Proxmox, and an undo
//     deletes only what this request made.
//   - A new vDC never gets the pool of another one, or a zone that VLANs or an
//     EVPN zone use. Node takes what is there, and deletes it with the vDC.
//   - Changing the shared bridges takes admin.settings on every route.
//   - A policy is only taken away when its storage could be read.
//   - The routes for Backup Servers ask for the provider tenant, and a binding
//     must belong to the vDC in the address. See also bindings.go.
//   - Reading the use of a vDC changes nothing in Proxmox.
package vdcadmin

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const path = "/api/v1/admin/vdcs"
	row := func(param, action string) *audit.Route {
		return &audit.Route{Category: "admin", ResourceType: "vdc", ResourceParam: param, Action: action}
	}
	k.Path(path, map[string]api.Route{
		"GET":  {Do: list, Token: "admin-vdcs-list"},
		"POST": {Do: admin("admin.settings.vdcs", create), Token: "admin-vdc-create", Audit: row("", "")},
	})
	k.Path(path+"/{id}", map[string]api.Route{
		"GET":    {Do: read, Token: "admin-vdc-get"},
		"PUT":    {Do: admin("admin.settings.vdcs", change), Token: "admin-vdc-update", Audit: row("id", "")},
		"DELETE": {Do: admin("admin.settings.vdcs", remove), Token: "admin-vdc-delete", Audit: row("id", "")},
	})
	k.Path(path+"/{id}/usage", map[string]api.Route{"GET": {Do: admin("admin.settings", usage)}})
	k.Path(path+"/{id}/usage/history", map[string]api.Route{"GET": {Do: admin("admin.settings", vdc.AnyHistory)}})
	k.Path(path+"/{id}/shared-bridges", map[string]api.Route{
		"GET": {Do: admin("admin.settings", listBridges)},
		"PUT": {Do: admin("admin.settings", setBridges), Audit: row("id", "")},
	})
	k.Path(path+"/{id}/zone", map[string]api.Route{
		"GET":  {Do: admin("admin.settings", showZone)},
		"POST": {Do: admin("admin.settings", syncZone), Audit: row("id", "")},
	})
	registerBindings(k, path+"/{id}/pbs-bindings")
	k.Path(path+"/{id}/transport/provision", map[string]api.Route{
		"GET":  {Do: admin("admin.settings", showInterfaces)},
		"POST": {Do: admin("admin.settings", provision), Audit: row("id", "apply")},
	})
}

type data struct {
	Data any `json:"data"`
}

// done is the answer to a change. It says when a cluster does not use it yet,
// because somebody else is changing its network.
type done struct {
	Data       any  `json:"data"`
	NotApplied bool `json:"notApplied,omitempty"`
}

func bad(format string, args ...any) error {
	return api.Refuse(http.StatusBadRequest, fmt.Sprintf(format, args...))
}

func conflict(format string, args ...any) error {
	return api.Refuse(http.StatusConflict, fmt.Sprintf(format, args...))
}

// wrong is a value Node hands to its database library, which refuses it with an
// error of its own.
func wrong(what string) error { return api.Refuse(http.StatusInternalServerError, what) }

var errNoVDC = api.Refuse(http.StatusNotFound, "vDC not found")

// admin lets only an administrator of the provider in. What do changes goes on
// when the caller leaves, because the audit log keeps the request alive.
func admin(permission string, do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.ProviderAdmin(permission); err != nil {
			return err
		}
		return do(c)
	}
}

// reader also lets in a token that is limited to some connections. It sees only
// what is there.
func reader(c *api.Call) error {
	const permission = "admin.settings.view"
	if err := c.ProviderOnly(); err != nil {
		return err
	}
	if c.Caller.Kind != principal.Session && c.Caller.Holds(permission) {
		return nil
	}
	return c.CanGlobally(permission)
}

// visible keeps the vDCs on connections that a token reaches.
func visible(c *api.Call, all []vdc.Details) ([]vdc.Details, error) {
	return apitoken.Filter(c.Context(), c.Tokens, c.Caller, all, func(v vdc.Details) []string { return []string{v.Connection} })
}

func list(c *api.Call) error {
	if err := reader(c); err != nil {
		return err
	}
	all, err := vdc.List(c.Context(), c.DB, `$1 IN ('', v.tenant_id)`, c.R.URL.Query().Get("tenantId"))
	if err == nil {
		all, err = visible(c, all)
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{all})
}

// find returns the vDC of the request.
func find(c *api.Call) (vdc.Details, error) {
	found, err := vdc.List(c.Context(), c.DB, `v.id = $1`, c.Param("id"))
	if err == nil {
		found, err = visible(c, found)
	}
	if err == nil && len(found) == 0 {
		err = errNoVDC
	}
	if err != nil {
		return vdc.Details{}, err
	}
	return found[0], nil
}

func read(c *api.Call) error {
	if err := reader(c); err != nil {
		return err
	}
	v, err := find(c)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{v})
}

func usage(c *api.Call) error {
	v, err := find(c)
	if err != nil {
		return err
	}
	if c.R.URL.Query().Get("refresh") == "true" || !v.Counted() {
		quota := v.Quota
		if v, err = vdc.Refresh(c, v); err != nil {
			return err
		}
		v.Quota = quota
	}
	return c.JSON(http.StatusOK, data{map[string]any{"quota": v.Quota, "usage": v.Usage}})
}

// body reads a request. Null is refused as Node does, which reads its fields.
func body(c *api.Call) (loose.Object, error) {
	o, err := loose.Read(c.R.Body)
	if err != nil {
		return nil, wrong(err.Error())
	}
	return o, nil
}

func duplicate(err error) bool {
	var e *pgconn.PgError
	return errors.As(err, &e) && e.Code == "23505"
}

// failed puts words before an error of Proxmox. Other errors go to the log.
func failed(status int, what string, err error) error {
	if text, ok := vdcnet.Words(err); ok {
		return api.Refuse(status, what+text)
	}
	return fmt.Errorf("%s%w", what, err)
}

func tx(ctx context.Context, k *api.Kit, f func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, k.DB, f)
}

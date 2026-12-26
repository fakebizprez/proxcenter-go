// Package vdcnet has the networks of virtual datacenters: the ones a tenant
// makes in its own zone, the ones it shares between clusters in an EVPN zone,
// and the ones the provider stretches over the clusters of a tenant.
//
// A network lives in Proxmox and in the database. A change is made in Proxmox
// first, then written down, and undone in Proxmox when that fails. Before the
// first write and before each apply, backend/netguard looks whether somebody else
// is changing the network of the cluster.
package vdcnet

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Register adds the routes.
func Register(k *api.Kit) {
	vdcs := func(param string) *audit.Route {
		kind := "vnet"
		if param == "id" {
			kind = "vdc"
		}
		return &audit.Route{Category: "sdn", ResourceType: kind, ResourceParam: param}
	}
	k.Path("/api/v1/vdcs/{id}/vnets", map[string]api.Route{
		"GET":  {Do: listVNets, Token: "vdc-vnets-list"},
		"POST": {Do: addVNet, Token: "vdc-vnet-create", Audit: vdcs("id")},
	})
	k.Path("/api/v1/vdcs/{id}/vnets/{vnet}", map[string]api.Route{
		"GET":    {Do: readVNet, Token: "vdc-vnet-get"},
		"PUT":    {Do: changeVNet, Token: "vdc-vnet-update", Audit: vdcs("vnet")},
		"DELETE": {Do: deleteVNet, Token: "vdc-vnet-delete", Audit: vdcs("vnet")},
	})
	k.Path("/api/v1/vdcs/{id}/vnets/{vnet}/ipam", map[string]api.Route{"GET": {Do: addresses, Token: "vdc-vnet-ipam"}})
	k.Path("/api/v1/vdcs/{id}/vnets/{vnet}/ipam/next-free", map[string]api.Route{"GET": {Do: nextFree, Token: "vdc-vnet-ipam-next-free"}})
	k.Path("/api/v1/vdcs/{id}/evpn-networks", map[string]api.Route{"GET": {Do: listShared, Token: "vdc-evpn-networks"}})
	k.Path("/api/v1/vdcs/{id}/evpn-networks/{networkId}", map[string]api.Route{"PUT": {Do: spreadShared, Token: "vdc-evpn-network-update", Audit: vdcs("networkId")}})

	const path = "/api/v1/admin/tenant-networks"
	network := func(param, action string) *audit.Route {
		return &audit.Route{Category: "sdn", ResourceType: "tenant_network", ResourceParam: param, Action: action}
	}
	k.Path(path, map[string]api.Route{
		"GET":  {Do: provider(listNetworks)},
		"POST": {Do: provider(createNetwork), Audit: network("", "")},
	})
	k.Path(path+"/{id}", map[string]api.Route{
		"GET":    {Do: provider(readNetwork)},
		"PUT":    {Do: provider(updateNetwork), Audit: network("id", "")},
		"DELETE": {Do: provider(deleteNetwork), Audit: network("id", "")},
	})
	k.Path(path+"/{id}/members", map[string]api.Route{
		"POST":   {Do: provider(join), Audit: network("id", "")},
		"DELETE": {Do: provider(leave), Audit: network("id", "")},
	})
	k.Path(path+"/{id}/sync", map[string]api.Route{"POST": {Do: provider(syncZones), Audit: network("id", "sync")}})
	k.Path(path+"/{id}/reachability", map[string]api.Route{"POST": {Do: provider(testReach), NoAudit: "Ping test between transport peers"}})
}

type data struct {
	Data any `json:"data"`
}

// problem is an error whose text is for the caller. The status follows from the
// text, as in Node, because the text may come from Proxmox.
type problem string

func (p problem) Error() string { return string(p) }

func problemf(format string, args ...any) error { return problem(fmt.Sprintf(format, args...)) }

const errNoVDC = problem("vDC not found")

// words returns the text of an error of Proxmox, and ok false for an error the
// caller must not read.
func words(err error) (text string, ok bool) {
	var (
		p       problem
		status  *proxmox.StatusError
		connect *proxmox.ConnError
	)
	if errors.As(err, &p) || errors.As(err, &status) || errors.As(err, &connect) || errors.Is(err, proxmox.ErrNotFound) {
		return err.Error(), true
	}
	return "", false
}

// failed puts words before an error of Proxmox. Other errors stay as they are.
func failed(what string, err error) error {
	if text, ok := words(err); ok {
		return problem(what + ": " + text)
	}
	return fmt.Errorf("%s: %w", what, err)
}

// mapped answers an error with the status that a function gives its text.
func mapped(err error, status func(string) int) error {
	var refusal *api.Refusal
	if errors.As(err, &refusal) {
		return err
	}
	if text, ok := words(err); ok {
		return api.Refuse(status(text), text)
	}
	return err
}

func has(text string, parts ...string) bool {
	for _, p := range parts {
		if strings.Contains(text, p) {
			return true
		}
	}
	return false
}

var sdnFailure = regexp.MustCompile(`^Failed to (create|update|delete) SDN`)

// networkStatus is for errors about a network that spans vDCs.
func networkStatus(text string) int {
	switch about := strings.HasPrefix(text, "Tenant network:"); {
	case strings.HasPrefix(text, "Tenant network: not found"):
		return http.StatusNotFound
	case about && has(text, "already", "is still carried", "cannot change while", "still use"):
		return http.StatusConflict
	case sdnFailure.MatchString(text):
		return http.StatusBadGateway
	case strings.HasPrefix(text, "vDC not found"):
		return http.StatusNotFound
	case about, strings.HasPrefix(text, "Tenant not found"):
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func duplicate(err error) bool {
	var e *pgconn.PgError
	return errors.As(err, &e) && e.Code == "23505"
}

// networks does the work behind the routes. Its context outlives the request of
// a change, so that a caller who leaves does not stop one halfway.
type networks struct {
	*api.Kit
	ctx  context.Context
	late *atomic.Bool // whether a change was made that waits for a paused cluster
}

func working(ctx context.Context, k *api.Kit) networks { return networks{k, ctx, new(atomic.Bool)} }

func reads(c *api.Call) networks   { return working(c.Context(), c.Kit) }
func changes(c *api.Call) networks { return working(context.WithoutCancel(c.Context()), c.Kit) }

// held remembers a change that is made and waits, because the guard refused its
// apply.
func (w networks) held(err error) {
	if netguard.Refused(err) {
		w.late.Store(true)
	}
}

// changed is the answer to a change. It says when a cluster does not use it yet.
type changed struct {
	Data       any  `json:"data"`
	NotApplied bool `json:"notApplied,omitempty"`
}

func (w networks) changed(v any) changed { return changed{v, w.late.Load()} }

// Go refuses what it cannot check, where Node takes silence for free or unused.
var (
	errNoNumber   = api.Refuse(http.StatusServiceUnavailable, "Cannot choose a number for the network, because a cluster does not say which ones it uses. Try again later.")
	errMaybeInUse = api.Refuse(http.StatusServiceUnavailable, "Cannot tell whether the network is in use, because the configuration of a guest cannot be read. Try again later.")
	errNoAddress  = api.Refuse(http.StatusServiceUnavailable, "Cannot suggest an address, because the configuration of a guest cannot be read. Try again later.")
)

var making sync.Mutex

// alone runs f while nobody else, on this server or another, adds or deletes a
// network. So two requests cannot both take the last place of a quota or the same
// number. Calls must not nest, and none may be made inside a transaction that locks
// something: see Holds in backend/vdc for the order. The mutex comes first, so that those who wait hold no
// connection to the database.
func (w networks) alone(f func() error) error {
	making.Lock()
	defer making.Unlock()
	tx, err := w.DB.Begin(w.ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(w.ctx) }() // frees the lock, there is nothing to commit
	if _, err := tx.Exec(w.ctx, `SELECT pg_advisory_xact_lock(hashtext('proxcenter:vdc-networks'))`); err != nil {
		return fmt.Errorf("wait to add a network: %w", err)
	}
	return f()
}

func (w networks) tx(f func(pgx.Tx) error) error { return pgx.BeginFunc(w.ctx, w.DB, f) }

// pve loads a connection for the server itself. What the caller may do is
// decided before.
func (w networks) pve(id string) (proxmox.Connection, error) {
	return w.Loader.PVE(w.ctx, proxmox.System(authz.DefaultTenant), id)
}

// place is a vDC and the tenant a caller acts for: its own, or for the provider
// the owner of the vDC.
type place struct{ vdc, tenant, connection string }

// may checks a permission on a vDC. A tenant gets the refusal for a vDC that is
// not its own, and the provider an empty place for one that does not exist.
//
// Node takes a grant on any connection here (docs/security-fixes.md).
func may(c *api.Call, permission, id string, hidden string) (place, error) {
	token := c.Caller.Kind != principal.Session
	provider := c.Caller.Tenant == authz.DefaultTenant
	if _, err := c.Grants(); err != nil {
		return place{}, err
	}
	unsure := "Unable to verify vDC access"
	if token {
		unsure = "Unable to verify token scope"
	} else if err := c.Tenants.CheckTenant(c.Context(), c.TenantCaller()); err != nil {
		return place{}, err
	}
	cannot := func(err error) error {
		c.Log.Error("cannot look up a vDC", "error", err)
		return api.Refuse(http.StatusServiceUnavailable, unsure)
	}

	p := place{vdc: id}
	err := c.DB.QueryRow(c.Context(), `SELECT tenant_id, connection_id FROM vdcs WHERE id = $1`, id).Scan(&p.tenant, &p.connection)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return p, cannot(err)
	}
	if err != nil || !provider && p.tenant != c.Caller.Tenant {
		if !token {
			if err := c.CanGlobally(permission); err != nil {
				return p, err
			}
			if provider && hidden == "" {
				return place{vdc: id, tenant: authz.DefaultTenant}, nil
			}
		}
		if hidden == "" {
			hidden = string(errNoVDC)
		}
		return p, api.Refuse(http.StatusNotFound, hidden)
	}
	if token {
		visible, err := c.Tokens.Visible(c.Context(), c.Caller)
		if err != nil {
			return p, cannot(err)
		}
		if !visible[p.connection] {
			return p, &api.Refusal{Status: http.StatusForbidden, Body: map[string]string{"error": "Connection not in token scope", "connection": p.connection}}
		}
	}
	return p, c.Can(permission, authz.Connection(p.connection))
}

// provider lets only an administrator of the provider in.
func provider(do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.ProviderOnly(); err != nil {
			return err
		}
		if err := c.CanGlobally("admin.settings"); err != nil {
			return err
		}
		err := do(c)
		if duplicate(err) {
			return api.Refuse(http.StatusConflict, "A tenant network with this name or VNI already exists.")
		}
		return mapped(err, networkStatus)
	}
}

// body reads a JSON body. Null has no fields.
func body(c *api.Call) (loose.Object, error) {
	o, err := loose.Read(c.R.Body)
	if errors.Is(err, loose.ErrNull) {
		return loose.Object{}, nil
	}
	return o, err
}

// anyBody is body for a route that takes an empty object for a broken one.
func anyBody(c *api.Call) loose.Object {
	o, err := body(c)
	if err != nil {
		return loose.Object{}
	}
	return o
}

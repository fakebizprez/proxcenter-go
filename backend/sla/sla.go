// Package sla keeps service level policies and the maintenance windows that do
// not count against them, and holds them against what backend/uptime measured.
// docs/availability.md has the design of the figures.
package sla

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"
	"unicode/utf16"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/uptime"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const windows, policies = "/api/v1/sla/maintenance-windows", "/api/v1/sla/policies"
	windowRow := audit.Route{Category: "alerts", ResourceType: "sla_maintenance_window"}
	oneWindow := windowRow
	oneWindow.ResourceParam = "id"
	k.Path(windows, map[string]api.Route{
		"GET":  {Do: listWindows},
		"POST": {Do: addWindow, Audit: &windowRow},
	})
	k.Path(windows+"/{id}", map[string]api.Route{
		"PUT":    {Do: changeWindow, Audit: &oneWindow},
		"DELETE": {Do: removeWindow, Audit: &oneWindow},
	})
	k.Path(policies, map[string]api.Route{
		"GET":  {Do: listPolicies},
		"POST": {Do: addPolicy, Audit: &audit.Route{Category: "alerts", ResourceType: "sla_policy", ResourceNameBodyField: "name"}},
	})
	k.Path(policies+"/{id}", map[string]api.Route{
		"GET":    {Do: readPolicy},
		"PUT":    {Do: changePolicy, Audit: &audit.Route{Category: "alerts", ResourceType: "sla_policy", ResourceParam: "id", ResourceNameBodyField: "name"}},
		"DELETE": {Do: removePolicy, Audit: &audit.Route{Category: "alerts", ResourceType: "sla_policy", ResourceParam: "id"}},
	})
	k.Path("/api/v1/availability/overview", map[string]api.Route{"GET": {Do: overview}})
	k.Path("/api/v1/availability/settings", map[string]api.Route{
		"GET": {Do: showSettings},
		"PUT": {Do: saveSettings, Audit: &audit.Route{Category: "settings", ResourceType: "availability_settings"}},
	})
	uptime.Watch(k)
}

const (
	view   = "connection.view"
	manage = "alerts.manage"

	pageSize = 20
	mostRows = 5000 // guests in a policy
)

// code refuses with one word, so that no name outside the caller's reach is
// told.
func code(status int, word string) error { return api.Refuse(status, word) }

var (
	errNotFound = code(http.StatusNotFound, "not_found")
	errGuest    = code(http.StatusBadRequest, "guest_out_of_scope")
	errTarget   = code(http.StatusBadRequest, "target_out_of_scope")
	errBody     = code(http.StatusBadRequest, "invalid_body")
	errRef      = code(http.StatusBadRequest, "invalid_target_ref")
)

// reach is the part of the infrastructure a caller may measure: the Proxmox VE
// connections their tenant owns, where they hold connection.view.
type reach struct {
	*api.Call
	connections []string
}

func reachOf(c *api.Call) (reach, error) {
	r := reach{Call: c}
	scope, err := c.Scope(view)
	if err != nil {
		return r, err
	}
	infra, err := c.Infra()
	if err != nil {
		return r, err
	}
	if infra.Kind != tenant.Provider && infra.Kind != tenant.MSP {
		return r, errNotFound
	}
	rows, err := c.DB.Query(c.Context(), `SELECT id FROM "Connection" WHERE type = 'pve' ORDER BY id`)
	if err != nil {
		return r, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return r, err
	}
	mine, all := infra.Connections()
	for _, id := range ids {
		if (all || mine.Has(id)) && scope.HasInfraGrant(id) {
			r.connections = append(r.connections, id)
		}
	}
	return r, nil
}

// manager is reachOf for a change.
func manager(c *api.Call) (reach, error) {
	r, err := reachOf(c)
	if err == nil {
		_, err = c.Scope(manage)
	}
	return r, err
}

// whole reports whether the caller sees all of a connection.
func (r reach) whole(connection string) bool {
	return slices.Contains(r.connections, connection) && r.Can(view, authz.Connection(connection)) == nil
}

func (r reach) node(connection, node string) bool {
	return slices.Contains(r.connections, connection) && r.Can(view, authz.Node(connection, node)) == nil
}

var (
	idShape   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	refShape  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	nodeShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$`)
	pageShape = regexp.MustCompile(`^\d{1,5}$`)
)

// rowID is the id in the path.
func (r reach) rowID() (string, error) {
	id := r.Param("id")
	if !idShape.MatchString(id) {
		return "", errNotFound
	}
	return id, nil
}

func (r reach) body() (loose.Object, error) {
	var v any
	d := json.NewDecoder(r.R.Body)
	if d.Decode(&v) != nil || d.More() {
		return nil, errBody
	}
	o, ok := v.(map[string]any)
	if !ok {
		return nil, errBody
	}
	return o, nil
}

func page(value string) (int, bool) {
	if value == "" {
		return 1, true
	}
	n, _ := strconv.Atoi(value)
	return n, pageShape.MatchString(value) && n >= 1 && n <= 10000
}

func vmid(v any) (int, bool) {
	n, ok := loose.Integer(v)
	return n, ok && n > 0 && n < 1_000_000_000
}

// length counts as JavaScript does.
func length(s string) int { return len(utf16.Encode([]rune(s))) }

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

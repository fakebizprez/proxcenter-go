// Package ha has the routes about high availability: the services of a cluster,
// its affinity rules, and the settings that put every guest under protection.
//
// Intended differences from Node:
//
//   - The id of a service is checked before a change, as it is before a read.
//   - A service is only added when Proxmox says it does not have it. Node adds
//     one after any failed look.
//   - Whether something is missing is read from what Proxmox answers, not from
//     the address of the request, which can hold a guest number like 4040.
//   - Settings are saved only for a connection the caller can reach.
package ha

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const base = "/api/v1/connections/{id}/ha"
	row := func(resource, param, action string) *audit.Route {
		return &audit.Route{Category: "ha", ResourceType: resource, ResourceParam: param, Action: action}
	}
	k.Path(base, map[string]api.Route{"GET": {Do: overview}})
	k.Path(base+"/{sid}", map[string]api.Route{
		"GET":    {Do: service, Token: "ha-resource-get"},
		"POST":   {Do: saveService, Token: "ha-resource-upsert", Audit: row("ha", "sid", "")},
		"DELETE": {Do: removeService, Token: "ha-resource-delete", Audit: row("ha", "sid", "")},
	})
	k.Path(base+"/affinity-rules", map[string]api.Route{
		"GET":  {Do: rules, Token: "ha-affinity-list"},
		"POST": {Do: addRule, Token: "ha-affinity-create", Audit: row("ha_affinity_rule", "id", "")},
	})
	k.Path(base+"/affinity-rules/{ruleId}", map[string]api.Route{
		"GET":    {Do: rule, Token: "ha-affinity-get"},
		"PUT":    {Do: changeRule, Token: "ha-affinity-update", Audit: row("affinity_rule", "ruleId", "")},
		"DELETE": {Do: removeRule, Token: "ha-affinity-delete", Audit: row("affinity_rule", "ruleId", "")},
	})
	k.Path(base+"/auto-ha", map[string]api.Route{
		"GET": {Do: autoSettings, Token: "ha-auto-get"},
		"PUT": {Do: saveAuto, Token: "ha-auto-update", Audit: row("ha_auto_ha", "id", "")},
	})
	k.Path(base+"/auto-ha/sync", map[string]api.Route{"POST": {Do: protectAll, Token: "ha-auto-sync", Audit: row("ha_auto_ha", "id", "sync")}})
}

type data struct {
	Data    any    `json:"data"`
	Message string `json:"message,omitempty"`
}

// may checks a permission on the connection, for everyone but a tenant that has
// only a part of the cluster.
func may(c *api.Call, permission string) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	return c.Can(permission, authz.Connection(c.Param("id")))
}

func open(c *api.Call, permission string) (proxmox.Connection, error) {
	if err := may(c, permission); err != nil {
		return proxmox.Connection{}, err
	}
	return c.PVE(c.Param("id"))
}

// absent reports whether Proxmox answered that something does not exist.
func absent(err error, texts ...string) bool {
	var refused *proxmox.StatusError
	if !errors.As(err, &refused) {
		return false
	}
	if refused.Status == http.StatusNotFound {
		return true
	}
	_, said, _ := strings.Cut(refused.Message, ": ")
	for _, t := range texts {
		if strings.Contains(said, t) {
			return true
		}
	}
	return false
}

var empty = json.RawMessage("[]")

func overview(c *api.Call) error {
	conn, err := open(c, "connection.view")
	if err != nil {
		return err
	}
	// Each part may be missing: groups ended and rules began with Proxmox VE 9.
	paths := []string{"/cluster/ha/resources", "/cluster/ha/groups", "/cluster/ha/rules", "/cluster/ha/status/current"}
	parts, failed := make([]json.RawMessage, len(paths)), make([]error, len(paths))
	var version struct{ Version, Release string }
	var work sync.WaitGroup
	for i, path := range paths {
		work.Go(func() {
			parts[i], failed[i] = c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Path: path})
			if failed[i] != nil || len(parts[i]) == 0 || string(parts[i]) == "null" {
				parts[i] = empty
			}
		})
	}
	work.Go(func() {
		version, _ = proxmox.Get[struct{ Version, Release string }](c.Context(), c.Proxmox, conn, "/version")
	})
	work.Wait()
	full := "8.0.0"
	for _, v := range []string{version.Release, version.Version} {
		if v != "" {
			full = v
		}
	}
	return c.JSON(http.StatusOK, data{Data: map[string]any{
		"resources": parts[0], "groups": parts[1], "rules": parts[2], "status": parts[3],
		"pveVersion": full, "majorVersion": major(full), "rulesSupported": failed[2] == nil,
	}})
}

// major reads the number a version starts with, or 8.
func major(version string) int {
	first, _, _ := strings.Cut(version, ".")
	end := strings.IndexFunc(first, func(r rune) bool { return r < '0' || r > '9' })
	if end >= 0 {
		first = first[:end]
	}
	if n, err := strconv.Atoi(first); err == nil && n != 0 {
		return n
	}
	return 8
}

var errService = api.Refuse(http.StatusBadRequest, "Invalid HA service id")

func servicePath(c *api.Call) string {
	return "/cluster/ha/resources/" + proxmox.Escape(c.Param("sid"))
}

func service(c *api.Call) error {
	id := c.Param("id")
	kind, vmid, ok := tenant.HAGuest(c.Param("sid"))
	if !ok {
		return errService
	}
	if err := c.Can("node.view", authz.Connection(id)); err != nil {
		return err
	}
	conn, err := c.PVE(id)
	if err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	if err := infra.CheckGuests(c.Context(), c.Clusters(), tenant.GuestCheck{Connection: id, Type: kind, AnyNode: true, VMIDs: []string{vmid}}); err != nil {
		return err
	}
	raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Path: servicePath(c)})
	if err != nil && !noService(err) {
		return err
	}
	return c.JSON(http.StatusOK, data{Data: raw})
}

func noService(err error) bool { return absent(err, "does not exist", "no such resource") }

// openService checks whether the caller may change the service of the request.
// How a guest fails over concerns nodes a tenant does not manage, so only the
// provider decides it.
func openService(c *api.Call) (proxmox.Connection, error) {
	if err := c.Can("node.manage", authz.Connection(c.Param("id"))); err != nil {
		return proxmox.Connection{}, err
	}
	if err := c.ProviderOnly(); err != nil {
		return proxmox.Connection{}, err
	}
	if _, _, ok := tenant.HAGuest(c.Param("sid")); !ok {
		return proxmox.Connection{}, errService
	}
	return c.PVE(c.Param("id"))
}

func saveService(c *api.Call) error {
	conn, err := openService(c)
	if err != nil {
		return err
	}
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	_, err = c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Path: servicePath(c)})
	exists := err == nil
	if err != nil && !noService(err) {
		return err
	}
	var f proxmox.Form
	if !exists {
		f.Add("sid", c.Param("sid"))
	}
	given(&f, body, "group", "state")
	for _, name := range []string{"max_restart", "max_relocate"} {
		if body.Has(name) {
			f.Add(name, pveform.Text(body[name]))
		}
	}
	if body.Has("failback") {
		f.Add("failback", pveform.Flag(body["failback"]))
	}
	given(&f, body, "comment")
	r, message := proxmox.Request{Method: "POST", Path: "/cluster/ha/resources", Body: f}, "HA configuration created"
	if exists {
		r.Method, r.Path, message = "PUT", servicePath(c), "HA configuration updated"
	}
	raw, err := c.Proxmox.PVE(c.Context(), conn, r)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{raw, message})
}

// given adds the fields JavaScript takes for true.
func given(f *proxmox.Form, body loose.Object, names ...string) {
	for _, name := range names {
		if loose.Truthy(body[name]) {
			f.Add(name, pveform.Text(body[name]))
		}
	}
}

func removeService(c *api.Call) error {
	conn, err := openService(c)
	if err != nil {
		return err
	}
	if _, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "DELETE", Path: servicePath(c)}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{Message: "HA configuration removed"})
}

// Package cluster has the routes about a whole Proxmox VE cluster: its state,
// its members, its options, its notifications and metric servers, its device
// mappings and the next free VM id.
//
// Intended differences from Node:
//
//   - The details for joining a cluster need connection.manage.
//   - The bodies of metric servers and notification endpoints stay out of the
//     audit log, because headers of theirs can hold a credential.
//   - Reading a metric server leaves an audit row, because the answer shows
//     those headers.
//   - The device mappings a virtual datacenter may see, and whether a user sees
//     a guest, are asked of the cluster each time. Node keeps both in memory.
package cluster

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const base = "/api/v1/connections/{id}/cluster"
	row := func(resource, param string) *audit.Route {
		return &audit.Route{Category: "cluster", ResourceType: resource, ResourceParam: param}
	}
	secret := func(resource, param string) *audit.Route {
		r := row(resource, param)
		r.OmitRequestBody = true
		return r
	}
	k.Path(base, map[string]api.Route{"GET": {Do: status}})
	k.Path(base+"/config", map[string]api.Route{"GET": {Do: config}, "POST": {Do: form, Audit: row("cluster_config", "id")}})
	k.Path(base+"/options", map[string]api.Route{"GET": {Do: options}, "PUT": {Do: saveOptions, Audit: row("cluster_option", "id")}})
	k.Path(base+"/nextid", map[string]api.Route{"GET": {Do: nextID, Token: "vm-nextid"}})
	k.Path(base+"/mapping/{kind}", map[string]api.Route{"GET": {Do: mappings}})
	k.Path(base+"/metrics/server", map[string]api.Route{
		"GET":  {Do: list("/cluster/metrics/server")},
		"POST": {Do: addMetrics, Audit: secret("cluster_metrics_server", "id")},
	})
	k.Path(base+"/metrics/server/{serverId}", map[string]api.Route{
		"GET":    {Do: one("connection.manage", metricsPath), Audit: row("server", "serverId")}, // its headers may hold a token
		"PUT":    {Do: changeMetrics, Audit: secret("server", "serverId")},
		"DELETE": {Do: remove(metricsPath), Audit: row("server", "serverId")},
	})
	k.Path(base+"/notifications/targets", map[string]api.Route{"GET": {Do: targets}})
	k.Path(base+"/notifications/endpoints/{type}/{name}", map[string]api.Route{
		"GET":    {Do: one("connection.view", endpointPath)},
		"POST":   {Do: send("POST", endpointsPath), Audit: secret("endpoint", "name")},
		"PUT":    {Do: send("PUT", endpointPath), Audit: secret("endpoint", "name")},
		"DELETE": {Do: remove(endpointPath), Audit: row("endpoint", "name")},
	})
	k.Path(base+"/notifications/matchers", map[string]api.Route{
		"GET":  {Do: list(matchersPath(nil))},
		"POST": {Do: send("POST", matchersPath), Audit: row("cluster_notifications_matcher", "id")},
	})
	k.Path(base+"/notifications/matchers/{name}", map[string]api.Route{
		"GET":    {Do: one("connection.view", matcherPath)},
		"POST":   {Do: send("POST", matchersPath), Audit: row("matcher", "name")},
		"PUT":    {Do: send("PUT", matcherPath), Audit: row("matcher", "name")},
		"DELETE": {Do: remove(matcherPath), Audit: row("matcher", "name")},
	})
}

type data struct {
	Data any `json:"data"`
}

var done = data{map[string]bool{"success": true}}

// open checks a permission on the connection and loads it. A tenant that has
// only a part of the cluster gets nowhere.
func open(c *api.Call, permission string) (proxmox.Connection, error) {
	if err := c.NotIaaS(); err != nil {
		return proxmox.Connection{}, err
	}
	if err := c.Can(permission, authz.Connection(c.Param("id"))); err != nil {
		return proxmox.Connection{}, err
	}
	return c.PVE(c.Param("id"))
}

func listOf(raw json.RawMessage) json.RawMessage {
	if !bytes.HasPrefix(raw, []byte("[")) {
		return json.RawMessage("[]")
	}
	return raw
}

// nothing reports whether JavaScript takes the answer of Proxmox for false.
func nothing(raw json.RawMessage) bool {
	var v any
	return json.Unmarshal(raw, &v) != nil || !loose.Truthy(v)
}

func list(path string) func(*api.Call) error {
	return func(c *api.Call) error {
		conn, err := open(c, "connection.view")
		if err != nil {
			return err
		}
		raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Path: path})
		if err != nil {
			return err
		}
		return c.JSON(http.StatusOK, data{listOf(raw)})
	}
}

func one(permission string, path func(*api.Call) string) func(*api.Call) error {
	return func(c *api.Call) error {
		conn, err := open(c, permission)
		if err != nil {
			return err
		}
		raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Path: path(c)})
		if err != nil {
			return err
		}
		if nothing(raw) {
			raw = json.RawMessage("{}")
		}
		return c.JSON(http.StatusOK, data{raw})
	}
}

func remove(path func(*api.Call) string) func(*api.Call) error {
	return func(c *api.Call) error {
		conn, err := open(c, "connection.manage")
		if err != nil {
			return err
		}
		if _, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "DELETE", Path: path(c)}); err != nil {
			return err
		}
		return c.JSON(http.StatusOK, done)
	}
}

package cluster

import (
	"encoding/json"
	"net/http"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func metricsPath(c *api.Call) string {
	return "/cluster/metrics/server/" + proxmox.Escape(c.Param("serverId"))
}

func endpointsPath(c *api.Call) string {
	return "/cluster/notifications/endpoints/" + proxmox.Escape(c.Param("type"))
}

func endpointPath(c *api.Call) string {
	return endpointsPath(c) + "/" + proxmox.Escape(c.Param("name"))
}

func matchersPath(*api.Call) string { return "/cluster/notifications/matchers" }

func matcherPath(c *api.Call) string {
	return matchersPath(c) + "/" + proxmox.Escape(c.Param("name"))
}

// send passes the fields of the body on, all but the empty ones.
func send(method string, path func(*api.Call) string) func(*api.Call) error {
	return func(c *api.Call) error {
		conn, err := open(c, "connection.manage")
		if err != nil {
			return err
		}
		body, err := loose.Read(c.R.Body)
		if err != nil {
			return err
		}
		var f proxmox.Form
		for _, key := range pveform.Keys(body) {
			if body[key] != "" {
				f.Add(key, pveform.Text(body[key]))
			}
		}
		if _, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: method, Path: path(c), Body: f}); err != nil {
			return err
		}
		return c.JSON(http.StatusOK, done)
	}
}

// metricsFields adds the fields of a metric server. Proxmox takes 1 and 0 for
// true and false.
func metricsFields(f *proxmox.Form, body loose.Object, except ...string) {
	for _, name := range except {
		delete(body, name)
	}
	for _, key := range pveform.Keys(body) {
		v := body[key]
		if v == nil || v == "" {
			continue
		}
		if on, isBool := v.(bool); isBool {
			v = pveform.Flag(on)
		}
		pveform.Set(f, key, pveform.Text(v))
	}
}

func addMetrics(c *api.Call) error {
	conn, err := open(c, "connection.manage")
	if err != nil {
		return err
	}
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	if !loose.Truthy(body["serverId"]) {
		return api.Refuse(http.StatusBadRequest, "Missing serverId")
	}
	id := pveform.Text(body["serverId"])
	f := proxmox.Form{{"type", pveform.Field(body, "type")}}
	metricsFields(&f, body, "serverId", "type")
	if _, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "POST", Path: "/cluster/metrics/server/" + proxmox.Escape(id), Body: f}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, done)
}

func changeMetrics(c *api.Call) error {
	conn, err := open(c, "connection.manage")
	if err != nil {
		return err
	}
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	drop := body["delete"]
	var f proxmox.Form
	metricsFields(&f, body, "delete", "serverId", "id")
	if loose.Truthy(drop) {
		f.Add("delete", pveform.Text(drop))
	}
	if _, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "PUT", Path: metricsPath(c), Body: f}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, done)
}

// targets lists the endpoints of every kind. A kind that cannot be read is
// left out.
func targets(c *api.Call) error {
	conn, err := open(c, "connection.view")
	if err != nil {
		return err
	}
	raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Path: "/cluster/notifications/endpoints"})
	if err != nil {
		return err
	}
	var kinds []any
	_ = json.Unmarshal(listOf(raw), &kinds)
	found := make([][]map[string]any, len(kinds))
	var work sync.WaitGroup
	for i, k := range kinds {
		name, _ := k.(string)
		if o, isObject := k.(map[string]any); isObject {
			if name = loose.Text(o["name"]); name == "" {
				name = loose.Text(o["type"])
			}
		}
		if name == "" {
			continue
		}
		work.Go(func() {
			found[i], _ = proxmox.Get[[]map[string]any](c.Context(), c.Proxmox, conn, "/cluster/notifications/endpoints/"+proxmox.Escape(name))
			for _, e := range found[i] {
				if e != nil {
					e["type"] = name
				}
			}
		})
	}
	work.Wait()
	out := []map[string]any{}
	for _, list := range found {
		out = append(out, list...)
	}
	return c.JSON(http.StatusOK, data{out})
}

func options(c *api.Call) error {
	if err := c.Can("connection.view", authz.Connection(c.Param("id"))); err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	conn, err := c.PVE(c.Param("id"))
	if err != nil {
		return err
	}
	raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Path: "/cluster/options"})
	if err != nil {
		return err
	}
	if infra.Kind == tenant.IaaS {
		var all tenant.Row
		_ = json.Unmarshal(raw, &all)
		return c.JSON(http.StatusOK, data{tenant.ViewClusterOptions(all)})
	}
	if nothing(raw) {
		raw = json.RawMessage("{}")
	}
	// The address of the proxy may hold a password, and Node shows it to all.
	var all map[string]json.RawMessage
	var address string
	if json.Unmarshal(raw, &all) == nil && json.Unmarshal(all["http_proxy"], &address) == nil && audit.HidePassword(address) != address {
		grants, err := c.Grants()
		if err != nil {
			return err
		}
		if !grants.Can("connection.manage", authz.Connection(conn.ID)) {
			if all["http_proxy"], err = json.Marshal(audit.HidePassword(address)); err != nil {
				return err
			}
			return c.JSON(http.StatusOK, data{all})
		}
	}
	return c.JSON(http.StatusOK, data{raw})
}

var optionNames = []string{"description", "keyboard", "language", "console", "email_from", "http_proxy", "max_workers", "migration", "migration_unsecure",
	"ha", "mac_prefix", "bwlimit", "tag-style", "u2f", "webauthn", "replication", "crs", "notify", "next-id", "registered-tags", "user-tag-access", "consent-text"}

func saveOptions(c *api.Call) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	if err := c.Can("connection.manage", authz.Connection(c.Param("id"))); err != nil {
		return err
	}
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	conn, err := c.PVE(c.Param("id"))
	if err != nil {
		return err
	}
	var f proxmox.Form
	for _, name := range optionNames {
		if body.Has(name) {
			f.Add(name, pveform.Text(body[name]))
		}
	}
	if loose.Truthy(body["delete"]) {
		f.Add("delete", pveform.Text(body["delete"]))
	}
	if len(f) == 0 {
		return api.Refuse(http.StatusBadRequest, "No valid fields provided")
	}
	if _, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "PUT", Path: "/cluster/options", Body: f}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, done)
}

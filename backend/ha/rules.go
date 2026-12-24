package ha

import (
	"errors"
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
)

const (
	nodeAffinity     = "node-affinity"
	resourceAffinity = "resource-affinity"
)

func rulePath(c *api.Call) string { return "/cluster/ha/rules/" + proxmox.Escape(c.Param("ruleId")) }

// rules lists the affinity rules. A Proxmox VE before 9 has none, and an
// unknown connection gives the same answer, as in Node.
func rules(c *api.Call) error {
	unsupported := map[string]any{"data": empty, "unsupported": true}
	conn, err := open(c, "connection.view")
	if errors.Is(err, proxmox.ErrNotFound) {
		return c.JSON(http.StatusOK, unsupported)
	}
	if err != nil {
		return err
	}
	raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Path: "/cluster/ha/rules"})
	if absent(err, "not found") {
		return c.JSON(http.StatusOK, unsupported)
	}
	if err != nil {
		return err
	}
	if len(raw) == 0 || string(raw) == "null" {
		raw = empty
	}
	return c.JSON(http.StatusOK, data{Data: raw})
}

var errNoRule = api.Refuse(http.StatusNotFound, "HA affinity rule not found")

func rule(c *api.Call) error {
	conn, err := open(c, "connection.view")
	if err != nil {
		return err
	}
	raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Path: rulePath(c)})
	if absent(err, "does not exist") {
		return errNoRule
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{Data: raw})
}

func addRule(c *api.Call) error {
	conn, err := open(c, "connection.manage")
	if err != nil {
		return err
	}
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	if !loose.Truthy(body["type"]) {
		return api.Refuse(http.StatusBadRequest, "Rule type is required (node-affinity or resource-affinity)")
	}
	if !loose.Truthy(body["rule"]) {
		return api.Refuse(http.StatusBadRequest, "Rule name is required")
	}
	var f proxmox.Form
	given(&f, body, "type", "rule", "resources")
	switch body["type"] {
	case nodeAffinity:
		given(&f, body, "nodes")
		if body.Has("strict") {
			f.Add("strict", pveform.Flag(body["strict"]))
		}
		// Proxmox VE before 9.3 has no such property, so it is only sent when
		// it means something.
		if a := body["affinity"]; a == "positive" || a == "negative" {
			given(&f, body, "affinity")
		}
	case resourceAffinity:
		given(&f, body, "affinity")
	}
	if body.Has("disable") {
		f.Add("disable", pveform.Flag(body["disable"]))
	}
	given(&f, body, "comment")
	raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "POST", Path: "/cluster/ha/rules", Body: f})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{raw, "HA affinity rule created"})
}

func changeRule(c *api.Call) error {
	if err := may(c, "connection.manage"); err != nil {
		return err
	}
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	kind := body["type"]
	if body.Has("type") && kind != nodeAffinity && kind != resourceAffinity {
		return api.Refuse(http.StatusBadRequest, "Rule type must be node-affinity or resource-affinity")
	}
	conn, err := c.PVE(c.Param("id"))
	if err != nil {
		return err
	}
	if kind == nil { // Proxmox wants the type with every change
		now, err := proxmox.Get[loose.Object](c.Context(), c.Proxmox, conn, rulePath(c))
		if absent(err, "does not exist") {
			return errNoRule
		}
		if err != nil {
			return err
		}
		kind = now["type"]
	}
	var f proxmox.Form
	if loose.Truthy(kind) {
		f.Add("type", pveform.Text(kind))
	}
	for _, name := range []string{"resources", "nodes", "strict", "affinity", "disable", "comment"} {
		if !body.Has(name) {
			continue
		}
		if name == "strict" || name == "disable" {
			f.Add(name, pveform.Flag(body[name]))
		} else {
			f.Add(name, pveform.Text(body[name]))
		}
	}
	given(&f, body, "delete", "digest")
	raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "PUT", Path: rulePath(c), Body: f})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{raw, "HA affinity rule updated"})
}

func removeRule(c *api.Call) error {
	conn, err := open(c, "connection.manage")
	if err != nil {
		return err
	}
	if _, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "DELETE", Path: rulePath(c)}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{Message: "HA affinity rule deleted"})
}

package guests

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

var actions = []string{"start", "stop", "shutdown", "reboot", "reset", "suspend", "resume"}

var actionPermission = map[string]string{
	"start": "vm.start", "stop": "vm.stop", "shutdown": "vm.stop", "reboot": "vm.restart", "reset": "vm.restart",
	"suspend": "vm.suspend", "resume": "vm.suspend",
}

// power answers POST {action}.
func power(c *api.Call) error {
	g, action := fromPath(c), c.Param("action")
	if !slices.Contains(actions, action) {
		return api.Refuse(http.StatusBadRequest, "Invalid action: "+action+". Valid actions are: "+strings.Join(actions, ", "))
	}
	conn, err := g.allowed(c, actionPermission[action])
	if err != nil {
		return err
	}
	if slices.Contains([]string{"start", "reboot", "resume"}, action) { // each can start it anew
		if err := g.mayRun(c, conn); err != nil {
			return err
		}
	}
	result, err := change(c, conn, http.MethodPost, g.path("/status/"+action), nil)
	if err != nil {
		return err
	}
	if err := g.record(c, action, map[string]any{}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, struct {
		Data    json.RawMessage `json:"data"`
		Node    string          `json:"node"`
		Conn    string          `json:"connId"`
		Message string          `json:"message"`
	}{result, g.node, g.conn, fmt.Sprintf("Action '%s' executed on %s/%s", action, g.kind, g.vmid)})
}

// status answers GET status. It follows a guest that has moved to another node.
func status(c *api.Call) error {
	g := fromPath(c)
	if err := c.Can("vm.view", g.resource()); err != nil {
		return err
	}
	conn, err := g.open(c, true)
	if err != nil {
		return err
	}
	var movedTo *string
	now, err := proxmox.Get[map[string]json.RawMessage](c.Context(), c.Proxmox, conn, g.path("/status/current"))
	if isGone(err) {
		node, lookup := g.locate(c.Context(), c.Proxmox, conn)
		switch {
		case lookup != nil || node == g.node:
			return err
		case node == "":
			return api.Refuse(http.StatusNotFound, "Guest not found")
		}
		g.node, movedTo = node, &node
		if err := c.Can("vm.view", g.resource()); err != nil {
			return err
		}
		now, err = proxmox.Get[map[string]json.RawMessage](c.Context(), c.Proxmox, conn, g.path("/status/current"))
	}
	if err != nil {
		return err
	}
	data := map[string]any{"status": "unknown"}
	for _, name := range []string{"status", "name", "uptime", "cpu", "mem", "maxmem", "disk", "maxdisk"} {
		if v, ok := now[name]; ok && (name != "status" || string(v) != "null" && string(v) != `""`) {
			data[name] = v
		}
	}
	// Proxmox says that a machine runs also while it is paused.
	if string(now["qmpstatus"]) == `"paused"` {
		data["paused"] = true
	}
	return c.JSON(http.StatusOK, struct {
		Data    map[string]any `json:"data"`
		MovedTo *string        `json:"movedTo"`
	}{data, movedTo})
}

// template answers POST template, which cannot be undone.
func template(c *api.Call) error {
	g := fromPath(c)
	if g.kind != "qemu" && g.kind != "lxc" {
		return api.Refuse(http.StatusBadRequest, "Type must be 'qemu' or 'lxc'")
	}
	conn, err := g.allowed(c, "vm.config.hardware")
	if err != nil {
		return err
	}
	if card, err := g.publicCard(c.Context(), c.Kit, conn); err != nil {
		return err
	} else if card != nil {
		return held.Refuse("This guest has %s, and every copy of a template would have it too. Take it off first.", card.Called(c.Caller.Tenant))
	}
	result, err := change(c, conn, http.MethodPost, g.path("/template"), nil)
	if err != nil {
		return err
	}
	if err := g.record(c, "update", map[string]any{"action": "convert_to_template"}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, struct {
		Data    json.RawMessage `json:"data"`
		Message string          `json:"message"`
	}{result, "Convert to template operation started"})
}

// lock answers GET unlock: whether the guest is locked.
func lock(c *api.Call) error {
	g := fromPath(c)
	conn, err := g.allowed(c, "vm.view")
	if err != nil {
		return err
	}
	config, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/config"))
	if err != nil {
		return err
	}
	var data struct {
		Locked bool `json:"locked"`
		Type   any  `json:"lockType"`
	}
	if v := config["lock"]; loose.Truthy(v) {
		data.Locked, data.Type = true, v
	}
	return c.JSON(http.StatusOK, body(data))
}

// unlock answers POST unlock. It runs "qm unlock" or "pct unlock" on the node.
func unlock(c *api.Call) error {
	g := fromPath(c)
	if g.kind != "qemu" && g.kind != "lxc" {
		return api.Refuse(http.StatusBadRequest, "Invalid type. Must be 'qemu' or 'lxc'")
	}
	command, err := nodessh.UnlockCommand(g.kind, g.vmid)
	if err != nil {
		return api.Refuse(http.StatusBadRequest, "Invalid vmid")
	}
	conn, err := g.allowed(c, "vm.config.hardware")
	if err != nil {
		return err
	}
	config, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/config"))
	if err != nil {
		return err
	}
	held := config["lock"]
	if !loose.Truthy(held) {
		return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"unlocked": false, "reason": "not_locked"}, "message": "VM is not locked"})
	}
	at, err := c.SSHNodes.Endpoint(c.Context(), nodessh.Connection{ID: conn.ID, BaseURL: conn.BaseURL, BehindProxy: conn.BehindProxy}, g.node)
	if err != nil {
		return err
	}
	result, err := c.SSH.Run(c.Context(), g.conn, at.Target, nodessh.Command{Op: nodessh.OpUnlock, Line: command})
	if err != nil {
		return err
	}
	if !result.Success {
		// The error names the host and port, so it stays in the log.
		c.Log.Error("cannot unlock a guest", "connection", g.conn, "vmid", g.vmid, "error", result.Error)
		program := map[string]string{"qemu": "qm", "lxc": "pct"}[g.kind]
		return &api.Refusal{Status: http.StatusInternalServerError, Body: map[string]any{
			"error": "The unlock command could not be run on the node", "lockType": held,
			"hint": "Run manually on PVE node: " + program + " unlock " + strings.TrimSpace(g.vmid),
		}}
	}
	return c.JSON(http.StatusOK, map[string]any{
		"data":    map[string]any{"unlocked": true, "previousLock": held, "method": "ssh", "output": result.Output},
		"message": fmt.Sprintf("VM %s unlocked successfully (was locked: %s)", g.vmid, loose.Text(held)),
	})
}

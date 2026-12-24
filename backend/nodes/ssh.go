package nodes

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// run runs a command on the node. With sure, it first checks which machine
// answers, for a command that could harm the wrong one.
func (r *request) run(sure bool, command nodessh.Command) (nodessh.Result, nodessh.Target, error) {
	conn := nodessh.Connection{ID: r.conn.ID, BaseURL: r.conn.BaseURL, BehindProxy: r.conn.BehindProxy}
	at, err := r.SSHNodes.Endpoint(r.Context(), conn, r.node)
	if err != nil {
		return nodessh.Result{}, at.Target, err
	}
	if sure {
		err := r.SSH.VerifyTarget(r.Context(), conn, r.node, at.Target)
		var other *nodessh.WrongTargetError
		if errors.As(err, &other) {
			err = api.Refuse(other.Status, other.Message)
		}
		if err != nil {
			return nodessh.Result{}, at.Target, err
		}
	}
	// A command that changes a node is not cut off when the caller leaves.
	ctx := r.Context()
	if r.R.Method != http.MethodGet {
		ctx = context.WithoutCancel(ctx)
	}
	result, err := r.SSH.Run(ctx, r.id, at.Target, command)
	return result, at.Target, err
}

// failure explains a command that did not work.
func (r *request) failure(result nodessh.Result, at nodessh.Target, otherwise string) error {
	return api.Refuse(http.StatusInternalServerError, nodessh.TargetError(r.node, at, cmp.Or(result.Error, otherwise)))
}

func maintenance(r *request) error {
	found, err := r.get("/cluster/resources?type=node")
	if err != nil {
		return err
	}
	var state any
	if i := slices.IndexFunc(rows(found), func(n Row) bool { return n["node"] == r.node }); i >= 0 && rows(found)[i]["hastate"] == "maintenance" {
		state = "maintenance"
	}
	return r.data(map[string]any{"maintenance": state})
}

func setMaintenance(on bool) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.NotIaaS(); err != nil {
			return err
		}
		command, err := nodessh.MaintenanceCommand(on, c.Param("node"))
		if err != nil {
			return api.Refuse(http.StatusBadRequest, "Invalid node name")
		}
		if err := c.Can("node.manage", authz.Node(c.Param("id"), c.Param("node"))); err != nil {
			return err
		}
		r, err := open(c)
		if err != nil {
			return lost(err)
		}
		result, _, err := r.run(false, nodessh.Command{Op: nodessh.OpMaintenance, Line: command})
		if err != nil {
			return err
		}
		if !result.Success {
			return &api.Refusal{Status: http.StatusInternalServerError, Body: map[string]string{"error": result.Error, "hint": "Run manually on a PVE node: " + manual(on, r.node)}}
		}
		return c.JSON(http.StatusOK, map[string]any{"success": true, "method": "ssh", "output": result.Output})
	}
}

// manual is the maintenance command as an operator types it.
func manual(on bool, node string) string {
	return "ha-manager crm-command node-maintenance " + map[bool]string{true: "enable", false: "disable"}[on] + " " + node
}

func upgrade(r *request) error {
	restart := loose.Truthy(anyBody(r.Call)["auto_reboot"])
	result, at, err := r.run(true, nodessh.Command{Op: nodessh.OpUpgrade, Line: nodessh.UpgradeCommand(restart)})
	if err != nil {
		return err
	}
	if !result.Success {
		return r.failure(result, at, "Failed to start upgrade")
	}
	return r.JSON(http.StatusOK, map[string]bool{"started": true})
}

func reboot(r *request) error {
	result, at, err := r.run(true, nodessh.Command{Op: nodessh.OpReboot, Line: nodessh.RebootCommand()})
	if err != nil {
		return err
	}
	if !result.Success {
		return r.failure(result, at, "Failed to reboot node")
	}
	return r.JSON(http.StatusOK, map[string]bool{"rebooting": true})
}

func upgradeState(r *request) error {
	result, at, err := r.run(false, nodessh.Command{Op: nodessh.OpUpgradeStatus, Line: nodessh.UpgradeStatusCommand(), AsAccount: true})
	if err != nil {
		return err
	}
	if !result.Success {
		return r.failure(result, at, "Failed to poll upgrade status")
	}
	parts := append(strings.Split(result.Output, "---SEPARATOR---"), "", "")
	return r.JSON(http.StatusOK, map[string]any{
		"status": strings.TrimSpace(cmp.Or(parts[0], "UNKNOWN")), "logs": strings.TrimSpace(parts[1]), "reboot_required": strings.TrimSpace(parts[2]) == "YES",
	})
}

func checkSSHFS(r *request) error {
	result, _, err := r.run(false, nodessh.Command{Op: nodessh.OpToolCheck, Line: nodessh.SSHFSCheckCommand})
	if err != nil {
		r.Log.Warn("cannot look for sshfs on a node", "connection", r.id, "node", r.node, "error", err)
	}
	return r.data(map[string]bool{"installed": err == nil && result.Success && strings.Contains(result.Output, "sshfs")})
}

// sensorAge is how long temperatures are kept. A page asks for them often, and
// each reading opens an SSH session.
const sensorAge = time.Minute

type sensorReading struct {
	at   time.Time
	body any
}

type sensorCache struct {
	mu   sync.Mutex
	kept map[string]sensorReading
}

func (s *sensorCache) show(c *api.Call) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	if err := c.Can("node.view", authz.Node(c.Param("id"), c.Param("node"))); err != nil {
		return err
	}
	// The connection is loaded also for a reading that is kept, because that
	// tells whether the tenant may see it.
	r, err := open(c)
	if errors.Is(err, proxmox.ErrNotFound) {
		return api.Refuse(http.StatusInternalServerError, "Failed to read sensors")
	}
	if err != nil {
		return err
	}
	key := r.id + ":" + r.node
	s.mu.Lock()
	kept, ok := s.kept[key]
	s.mu.Unlock()
	if ok && time.Since(kept.at) < sensorAge {
		return r.data(kept.body)
	}
	result, _, err := r.run(false, nodessh.Command{Op: nodessh.OpSensors, Line: nodessh.SensorsCommand, Timeout: 8 * time.Second, AsAccount: true})
	if err == nil {
		err = c.Context().Err() // the caller left, which says nothing about the node
	}
	if err != nil {
		return hidden(c, err, "Failed to read sensors")
	}
	kept = sensorReading{at: time.Now(), body: map[string]any{"available": false, "reason": "ssh-unavailable"}}
	if result.Success {
		kept.body = sensorsIn(result.Output)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, old := range s.kept {
		if time.Since(old.at) >= sensorAge {
			delete(s.kept, k)
		}
	}
	s.kept[key] = kept
	return r.data(kept.body)
}

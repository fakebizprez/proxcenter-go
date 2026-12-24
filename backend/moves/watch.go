package moves

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// journey is a copy that runs, and what shall happen when it is complete.
type journey struct {
	from, to   proxmox.Connection
	kind, task string
	node, vmid string // on the source
	landing    landing
	remove     bool   // delete the source
	byTask     bool   // Proxmox deletes it at the end of the task
	pool       string // of the source
	restore    *restore
	every      time.Duration
	// mine is asked now and then, and at once before the source is deleted. When
	// it is false, someone else follows.
	mine func(sure bool) bool
}

type outcome int

const (
	copied     outcome = iota // the guest is on the target
	failed                    // it stays on the source
	unfinished                // the end was not seen in time
	unclear                   // it ended, and nothing tells how
)

const longest = 6 * time.Hour

var (
	errTaken   = errors.New("another process follows the move")
	errUnclear = errors.New("it is not known yet how the copy ended")
)

// watch follows a copy to its end and clears the source. An error means that
// nothing is known, and somebody should look again. left says that the source is
// still there although it should not be.
func (j *journey) watch(c *api.Call) (end outcome, exit string, left bool, err error) {
	log := c.Log.With("connection", j.from.ID, "type", j.kind, "vmid", j.vmid)
	path := "/nodes/" + proxmox.Escape(j.node) + "/tasks/" + proxmox.Escape(j.task)
	var state object
	for start := time.Now(); ; {
		if !j.mine(false) {
			return 0, "", false, errTaken
		}
		if state, err = proxmox.Get[object](c.Context(), c.Proxmox, j.from, path+"/status"); err == nil && state["status"] == "stopped" {
			break
		}
		if time.Since(start) >= longest {
			log.Warn("the end of a copy was not seen, nothing is changed", "task", j.task)
			if j.restore != nil {
				log.Warn("high availability and replication stay off", "had", j.restore.Capture)
			}
			return unfinished, "", false, nil
		}
		select {
		case <-c.Context().Done():
			return 0, "", false, c.Context().Err()
		case <-time.After(j.every):
		}
	}
	exit = loose.Text(state["exitstatus"])
	switch end, err := j.ended(c, path, exit); {
	case err != nil:
		return 0, "", false, err
	case end == unclear:
		log.Warn("a copy ended and nothing tells how, nothing is changed", "task", j.task, "exit", exit)
		if j.restore != nil {
			log.Warn("high availability and replication stay off", "had", j.restore.Capture)
		}
		return end, exit, false, nil
	case end == failed:
		log.Info("a copy to another cluster failed", "exit", exit)
		if j.restore != nil && !j.restore.stay {
			j.restore.putBack(c, j.from, log)
		}
		return end, exit, false, nil
	}

	config, err := proxmox.Get[object](c.Context(), c.Proxmox, j.from, at(j.node, j.kind, j.vmid)+"/config")
	absent := gone(err)
	free := false
	switch {
	case absent:
	case err != nil:
		log.Warn("cannot read the source of a copy", "error", err)
	default:
		free = j.unlock(c, config)
	}
	if r := j.restore; r != nil && (r.HA || r.Replication) {
		if !r.apply(c, j.to, j.kind, j.landing.vmid, log) {
			return copied, exit, !absent, nil
		}
	}
	switch {
	case absent:
		if j.byTask {
			j.sweep(c, log)
		}
		return copied, exit, false, nil
	case !j.remove:
		return copied, exit, true, nil
	case !free:
		log.Warn("the source of a copy stays, because it is locked or cannot be read")
		return copied, exit, true, nil
	}
	return copied, exit, !j.delete(c, config, log), nil
}

// ended reads how a copy ended from the exit of its task. After problems or
// warnings only the log tells whether the guest arrived.
func (j *journey) ended(c *api.Call, task, exit string) (outcome, error) {
	warned := strings.HasPrefix(exit, "WARNINGS")
	switch {
	case exit == "OK":
		return copied, nil
	case exit == "", exit == "unexpected status", strings.HasPrefix(exit, "unable to read tail"):
		return unclear, nil // Proxmox does not know it either
	case !warned && !strings.Contains(exit, "migration problems") && !strings.Contains(exit, "migration finished with problems"):
		return failed, nil
	}
	const page = 5000
	for start := 0; ; start += page {
		query := "/log?limit=" + strconv.Itoa(page)
		if start > 0 {
			query += "&start=" + strconv.Itoa(start)
		}
		lines, err := list(c, j.from, task+query)
		var no *proxmox.StatusError
		switch {
		case errors.As(err, &no) && no.Status >= 400 && no.Status < http.StatusBadGateway: // asking again helps nothing
			return unclear, nil
		case err != nil:
			return 0, errors.Join(errUnclear, err)
		case slices.ContainsFunc(lines, func(l object) bool {
			text := loose.Text(l["t"])
			return strings.Contains(text, "migration status: completed") || strings.Contains(text, "migration completed")
		}):
			return copied, nil
		case len(lines) >= page:
		case warned:
			return unclear, nil
		default:
			return failed, nil
		}
	}
}

// unlock removes the lock that a copy leaves on its source.
func (j *journey) unlock(c *api.Call, config object) bool {
	switch lock := config["lock"]; {
	case !loose.Truthy(lock):
		return true
	case lock != "migrate":
		c.Log.Warn("the source of a copy has a lock of something else", "connection", j.from.ID, "vmid", j.vmid, "lock", lock)
		return false
	}
	line, err := nodessh.UnlockCommand(j.kind, j.vmid)
	if err != nil {
		return false
	}
	to, err := c.SSHNodes.Endpoint(c.Context(), nodessh.Connection{ID: j.from.ID, BaseURL: j.from.BaseURL, BehindProxy: j.from.BehindProxy}, j.node)
	if err == nil {
		var result nodessh.Result
		if result, err = c.SSH.Run(c.Context(), j.from.ID, to.Target, nodessh.Command{Op: nodessh.OpUnlock, Line: line}); err == nil && result.Success {
			return true
		}
		if err == nil {
			err = errors.New(result.Error)
		}
	}
	// It may have been released meanwhile.
	config, read := proxmox.Get[object](c.Context(), c.Proxmox, j.from, at(j.node, j.kind, j.vmid)+"/config")
	if read == nil && config != nil && !loose.Truthy(config["lock"]) {
		return true
	}
	c.Log.Warn("cannot unlock the source of a copy", "connection", j.from.ID, "vmid", j.vmid, "error", err)
	return false
}

// board returns the identity of a machine, which a copy keeps and a new machine
// does not have. A container has none.
func board(config object) string {
	line, _ := config["smbios1"].(string)
	id, _ := option(line, "uuid")
	return strings.ToLower(id)
}

// arrived reports whether the target has the guest that the source shows.
func (j *journey) arrived(c *api.Call, source object) error {
	config, err := proxmox.Get[object](c.Context(), c.Proxmox, j.to, at(j.landing.node, j.kind, j.landing.vmid)+"/config")
	switch {
	case err != nil:
		return err
	case config == nil:
		return errors.New("the target shows no configuration")
	case board(source) != board(config):
		return errors.New("the guests on the source and the target are not the same")
	}
	return nil
}

// delete destroys the source. It reports whether the source is gone.
func (j *journey) delete(c *api.Call, source object, log interface{ Warn(string, ...any) }) bool {
	if err := j.arrived(c, source); err != nil {
		log.Warn("the source of a copy stays, because the target is not sure", "error", err)
		return false
	}
	if !j.mine(true) {
		return false
	}
	path := at(j.node, j.kind, j.vmid)
	query := "?purge=1"
	destroy, kept := guests.Unreferenced(c, j.from, j.kind, j.node, j.vmid)
	if destroy {
		query += "&destroy-unreferenced-disks=1"
	} else {
		log.Warn("some disks named after the source of a copy stay", "volumes", kept)
	}
	_, err := change(c, j.from, http.MethodDelete, path+query, nil)
	if err == nil || gone(err) {
		return true
	}
	log.Warn("cannot delete the source of a copy", "error", err)
	if proxmox.MaybeDone(err) { // it may have worked
		_, err = proxmox.Get[object](c.Context(), c.Proxmox, j.from, path+"/config")
		return gone(err)
	}
	return false
}

// always is for a copy that nobody else can follow.
func always(bool) bool { return true }

// background gives work after an answer the time it needs.
func background(c *api.Call) (*api.Call, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(c.Context(), longest+time.Hour)
	own := *c
	own.R = c.R.WithContext(ctx)
	return &own, cancel
}

package proxmox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// WriteGuestConfig changes the configuration of a guest and waits up to 45
// seconds for it. task is the task Proxmox started, if any, and running says
// that it goes on, or that nobody could tell. A virtual machine takes the call
// that starts a task, because the other one blocks while memory is unplugged.
func (c *Client) WriteGuestConfig(ctx context.Context, conn Connection, kind, node, vmid string, form Form) (task string, running bool, err error) {
	method := "PUT"
	if kind == "qemu" {
		method = "POST"
		// Proxmox answers without a task when it is done within this time.
		if wait := min(3, int(c.timeouts.PVE/time.Second)-1); wait > 0 {
			form = append(form[:len(form):len(form)], [2]string{"background_delay", strconv.Itoa(wait)})
		}
	}
	raw, err := c.PVE(ctx, conn, Request{Method: method, Path: "/nodes/" + Escape(node) + "/" + kind + "/" + Escape(vmid) + "/config", Body: form})
	if err != nil {
		return "", false, err
	}
	_ = json.Unmarshal(raw, &task)
	on := TaskNode(task)
	if on == "" {
		return "", false, nil
	}
	exit, stopped, err := c.WaitForTaskStopped(ctx, conn, on, task, ConfigWait)
	switch {
	case err != nil:
		return task, true, err
	case !stopped:
		return task, true, nil
	case exit == "":
		return task, false, errors.New("PVE task failed: unknown error")
	case exit != "OK":
		return task, false, fmt.Errorf("PVE task failed: %s", exit)
	}
	return task, false, nil
}

// ConfigWait is how long a change of a configuration is waited for. Tests make it
// shorter.
var ConfigWait = TaskWait{Timeout: 45 * time.Second, Interval: time.Second}

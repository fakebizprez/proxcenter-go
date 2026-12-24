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
// seconds for it. A longer change goes on in Proxmox, and its task id is
// returned. A virtual machine takes the call that starts a task, because the
// other one blocks while memory is unplugged.
func (c *Client) WriteGuestConfig(ctx context.Context, conn Connection, kind, node, vmid string, form Form) (running string, err error) {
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
		return "", err
	}
	var task string
	_ = json.Unmarshal(raw, &task)
	on := TaskNode(task)
	if on == "" {
		return "", nil
	}
	exit, stopped, err := c.WaitForTaskStopped(ctx, conn, on, task, TaskWait{Timeout: configWait, Interval: configPoll})
	switch {
	case err != nil:
		return task, err
	case !stopped:
		return task, nil
	case exit == "":
		return "", errors.New("PVE task failed: unknown error")
	case exit != "OK":
		return "", fmt.Errorf("PVE task failed: %s", exit)
	}
	return "", nil
}

// Tests make these shorter.
var configWait, configPoll = 45 * time.Second, time.Second

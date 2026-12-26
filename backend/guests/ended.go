package guests

import (
	"context"
	"errors"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Tests make these shorter.
var (
	// Settling is how long Proxmox may need to begin with something whose answer was lost.
	Settling = 3 * time.Second
	// Unlocking is the time between two looks whether a guest is still locked.
	Unlocking = 3 * time.Second
)

const longest = 24 * time.Hour // a rollback or a restore

// ErrUnseen is why nobody knows how a task ended that is over by now.
var ErrUnseen = errors.New("nobody could see how the task in Proxmox ended")

// Ended waits until a task is over that gives a guest another configuration, however long
// that takes, and returns how it ended as WaitForTask does. task is "" when its answer was
// lost. When its end cannot be seen, it waits until the guest is not locked any more.
func Ended(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, kind, node, vmid, task string) error {
	if task != "" {
		err := p.WaitForTask(ctx, conn, node, task, proxmox.TaskWait{Timeout: longest})
		var ended *proxmox.TaskError
		if err == nil || errors.As(err, &ended) {
			return err
		}
	}
	g := guest{conn.ID, kind, node, vmid}
	wait := Settling
	for end := time.Now().Add(longest); time.Now().Before(end); wait = Unlocking {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
		config, err := proxmox.Get[object](ctx, p, conn, g.path("/config"))
		if isGone(err) || err == nil && !loose.Truthy(config["lock"]) {
			break
		}
	}
	return ErrUnseen
}

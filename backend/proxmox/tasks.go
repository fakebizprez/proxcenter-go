package proxmox

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

var upidPattern = regexp.MustCompile(`^UPID:([^\s:]+):`)

// TaskNode returns the node a task id names, or "" when it is not a task id.
func TaskNode(upid string) string {
	if m := upidPattern.FindStringSubmatch(upid); m != nil {
		return m[1]
	}
	return ""
}

// TaskWait says how long and how often to look at a task. The zero value has
// Node's defaults.
type TaskWait struct {
	Timeout        time.Duration // 10 minutes
	Interval       time.Duration // 3 seconds
	AcceptWarnings bool          // a task that ended with warnings did its job
}

func (w TaskWait) withDefaults() TaskWait {
	if w.Timeout <= 0 {
		w.Timeout = 10 * time.Minute
	}
	if w.Interval <= 0 {
		w.Interval = 3 * time.Second
	}
	return w
}

// TaskError is a task that ended badly. Any other error of WaitForTask means
// that the end was not seen.
type TaskError struct{ Exit string }

func (e *TaskError) Error() string { return "PVE task failed: " + e.Exit }

// WaitForTask waits until a task of Proxmox VE ends, and returns an error if
// it failed. node counts only when upid does not name one: a task is known
// only to the node that runs it.
//
// A failed look at the task is tried again, because the task goes on while it
// cannot be read. Only a refusal ends the wait.
func (c *Client) WaitForTask(ctx context.Context, conn Connection, node, upid string, w TaskWait) error {
	w = w.withDefaults()
	if n := TaskNode(upid); n != "" {
		node = n
	}
	var last error
	exit, stopped, err := c.watchTask(ctx, conn, node, upid, w, func(err error) bool {
		last = err
		return isRefusal(err)
	})
	switch {
	case err != nil:
		return err
	case !stopped:
		unread := ""
		if last != nil {
			unread = " (last poll failed: " + last.Error() + ")"
		}
		return fmt.Errorf("PVE task timed out after %.0fs%s", math.Floor(w.Timeout.Seconds()+0.5), unread)
	case exit == "OK" || w.AcceptWarnings && strings.HasPrefix(exit, "WARNINGS"):
		return nil
	case exit == "":
		exit = "unknown error"
	}
	return &TaskError{exit}
}

// WaitForTaskStopped waits until a task is known to have stopped, however it
// ended, and returns its exit status. stopped is false when time ran out. As
// in Node, it asks the node it is given, even if upid names another.
func (c *Client) WaitForTaskStopped(ctx context.Context, conn Connection, node, upid string, w TaskWait) (exit string, stopped bool, err error) {
	return c.watchTask(ctx, conn, node, upid, w.withDefaults(), func(error) bool { return false })
}

// watchTask gives the outcome of each look to looked, which can end the wait.
func (c *Client) watchTask(ctx context.Context, conn Connection, node, upid string, w TaskWait, looked func(error) bool) (string, bool, error) {
	path := "/nodes/" + Escape(node) + "/tasks/" + Escape(upid) + "/status"
	for start := time.Now(); time.Since(start) < w.Timeout; {
		data, err := c.PVE(ctx, conn, Request{Path: path})
		if ctx.Err() != nil {
			return "", false, contextError(ctx.Err())
		}
		if looked(err) {
			return "", false, err
		}
		var task map[string]any
		if err == nil && json.Unmarshal(data, &task) == nil && task["status"] == "stopped" {
			exit := ""
			if task["exitstatus"] != nil {
				exit = fmt.Sprint(task["exitstatus"])
			}
			return exit, true, nil
		}
		select {
		case <-ctx.Done():
			return "", false, contextError(ctx.Err())
		case <-time.After(w.Interval):
		}
	}
	return "", false, nil
}

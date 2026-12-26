package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Ref names a guest.
type Ref struct {
	Cluster, Kind, Node string
	VMID                int
}

func (r Ref) path() string {
	return fmt.Sprintf("/api/v1/connections/%s/guests/%s/%s/%d", url.PathEscape(r.Cluster), url.PathEscape(r.Kind), url.PathEscape(r.Node), r.VMID)
}

func (r Ref) key() string {
	return "/api/v1/guests/" + url.PathEscape(fmt.Sprintf("%s:%s:%s:%d", r.Cluster, r.Kind, r.Node, r.VMID))
}

type data[T any] struct {
	Data T `json:"data"`
}

func read[T any](ctx context.Context, c *Client, path string) (T, error) {
	a, err := Get[data[T]](ctx, c, path)
	return a.Data, err
}

// Config is the configuration of a guest as Proxmox names it.
func (c *Client) Config(ctx context.Context, r Ref) (map[string]any, error) {
	return read[map[string]any](ctx, c, r.path()+"/config")
}

// Snapshot is a state of a guest to go back to.
type Snapshot struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Taken       int64  `json:"snaptime"` // seconds since 1970
	Memory      flag   `json:"vmstate"`
	Parent      string `json:"parent"`
}

// flag is a yes or no that Proxmox writes as a number.
type flag bool

func (f *flag) UnmarshalJSON(raw []byte) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	*f = v == true || v == 1.0 || v == "1"
	return nil
}

// Snapshots lists the snapshots of a guest, newest first.
func (c *Client) Snapshots(ctx context.Context, r Ref) ([]Snapshot, error) {
	a, err := read[struct {
		Snapshots []Snapshot `json:"snapshots"`
	}](ctx, c, r.key()+"/snapshots")
	return a.Snapshots, err
}

// TakeSnapshot starts a snapshot. memory keeps the memory of a running machine
// too.
func (c *Client) TakeSnapshot(ctx context.Context, r Ref, name, description string, memory bool) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, r.key()+"/snapshots", map[string]any{"name": name, "description": description, "vmstate": memory})
	return err
}

// DeleteSnapshot starts the deletion of a snapshot.
func (c *Client) DeleteSnapshot(ctx context.Context, r Ref, name string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, r.key()+"/snapshots?name="+url.QueryEscape(name), nil)
	return err
}

// RollBack starts to bring a guest back to a snapshot. What came after it is
// lost.
func (c *Client) RollBack(ctx context.Context, r Ref, name string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, r.key()+"/snapshots/"+url.PathEscape(name), nil)
	return err
}

// GuestTask is something Proxmox did with a guest.
type GuestTask struct {
	ID       string `json:"upid"`
	Type     string `json:"type"`
	Status   string `json:"status"` // running, success, warning or error
	Text     string `json:"statusText"`
	Start    int64  `json:"starttime"`
	Duration string `json:"durationFormatted"`
	User     string `json:"user"`
	Node     string `json:"node"`
}

// GuestTasks lists the last tasks of a guest, newest first.
func (c *Client) GuestTasks(ctx context.Context, r Ref) ([]GuestTask, error) {
	a, err := read[struct {
		Tasks []GuestTask `json:"tasks"`
	}](ctx, c, r.key()+"/tasks")
	return a.Tasks, err
}

// Storage is a place for disks, images or backups.
type Storage struct {
	ID          string   `json:"id"`
	Name        string   `json:"storage"`
	Type        string   `json:"type"`
	Shared      bool     `json:"shared"`
	Cluster     string   `json:"connId"`
	ClusterName string   `json:"connectionName"`
	Node        string   `json:"node"`
	Nodes       []string `json:"allNodes"`
	Used        float64  `json:"used"`
	Total       float64  `json:"total"`
	Percent     float64  `json:"usedPct"`
	Content     []string `json:"content"`
	Status      string   `json:"status"`
}

// Storages lists the storages of every cluster, and the names of the clusters
// that did not answer.
func (c *Client) Storages(ctx context.Context) (all []Storage, missing []string, err error) {
	a, err := Get[struct {
		Data    []Storage `json:"data"`
		Missing []struct {
			Name string `json:"connName"`
		} `json:"unavailable"`
	}](ctx, c, "/api/v1/storage")
	for _, m := range a.Missing {
		missing = append(missing, m.Name)
	}
	return a.Data, missing, err
}

// Task is something Proxmox does now.
type Task struct {
	ID          string    `json:"id"`
	Start       time.Time `json:"startTime"`
	Label       string    `json:"typeLabel"`
	Entity      string    `json:"entity"`
	Node        string    `json:"node"`
	User        string    `json:"user"`
	Cluster     string    `json:"connectionId"`
	ClusterName string    `json:"connectionName"`
}

// Running lists what every cluster does now, newest first.
func (c *Client) Running(ctx context.Context) ([]Task, error) {
	return read[[]Task](ctx, c, "/api/v1/tasks/running")
}

// TaskDetail is how a task goes, with its log.
type TaskDetail struct {
	Status   string  `json:"status"`
	Exit     string  `json:"exitstatus"`
	Reason   string  `json:"failureReason"`
	Duration string  `json:"duration"`
	Progress float64 `json:"progress"`
	Message  string  `json:"message"`
	Log      []struct {
		Text string `json:"t"`
	} `json:"logs"`
}

// Task reads how a task goes.
func (c *Client) Task(ctx context.Context, cluster, node, id string) (*TaskDetail, error) {
	return Get[*TaskDetail](ctx, c, "/api/v1/tasks/"+url.PathEscape(cluster)+"/"+url.PathEscape(node)+"/"+url.PathEscape(id))
}

// Change changes settings of a guest, which have the names of Proxmox. The others
// stay as they are.
func (c *Client) Change(ctx context.Context, r Ref, settings map[string]any) error {
	_, err := Send[struct{}](ctx, c, http.MethodPut, r.path()+"/config", settings)
	return err
}

// Move starts to move a guest to another node of its cluster. A virtual machine
// that runs keeps running, and a container restarts there.
func (c *Client) Move(ctx context.Context, r Ref, node string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, r.path()+"/migrate", map[string]any{"target": node, "online": true})
	return err
}

// MoveThrough moves a guest as Move does, and waits until it is there.
func (c *Client) MoveThrough(ctx context.Context, r Ref, node string) error {
	a, err := Send[data[string]](ctx, c, http.MethodPost, r.path()+"/migrate", map[string]any{"target": node, "online": true})
	if err != nil {
		return err
	}
	return c.Finish(ctx, r.Cluster, r.Node, a.Data)
}

// Finish waits until a task is over. Its error is what the task ended with.
func (c *Client) Finish(ctx context.Context, cluster, node, task string) error {
	for failed := 0; ; {
		t, err := c.Task(ctx, cluster, node, task)
		if err == nil {
			failed = 0
		} else if failed++; failed == 5 {
			return fmt.Errorf("it is under way, but its task cannot be read: %w", err)
		}
		if err == nil && t.Status != "running" {
			if t.Exit != "OK" && !strings.HasPrefix(t.Exit, "WARNINGS") {
				return errors.New(t.Exit)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(taskEvery):
		}
	}
}

const taskEvery = 2 * time.Second

// Delete deletes a guest with its disks, and takes it out of backup jobs and high
// availability. The guest must be stopped. notice is what stays and still costs, such as
// a public address, or "".
func (c *Client) Delete(ctx context.Context, r Ref) (notice string, err error) {
	a, err := Send[struct{ Notice string }](ctx, c, http.MethodDelete, r.path()+"?purge=1", nil)
	return a.Notice, err
}

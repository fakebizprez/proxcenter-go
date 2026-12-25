package client

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Timetable says when something happens by itself: every so many minutes, or at a
// time of day on some days of the week.
type Timetable struct {
	Every int    `json:"every,omitempty"` // minutes
	At    string `json:"at,omitempty"`    // such as "02:30"
	Days  []int  `json:"days,omitempty"`  // 0 is Sunday. None means every day.
	Zone  string `json:"zone,omitempty"`  // such as "Europe/Vienna"
}

// ReplicationPlan copies guests of one cluster to another.
type ReplicationPlan struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Source        string     `json:"source"`
	SourceName    string     `json:"sourceName"`
	SourceStorage string     `json:"sourceStorage"` // where its backups go
	Target        string     `json:"target"`
	TargetName    string     `json:"targetName"`
	Node          string     `json:"node"`
	Storage       string     `json:"storage"`      // where the disks go
	FetchStorage  string     `json:"fetchStorage"` // the name of the first storage on the target
	First         int        `json:"firstNumber"`
	Keep          int        `json:"keep"`
	Limit         int        `json:"limitMinutes"`
	Schedule      Timetable  `json:"schedule"`
	Enabled       bool       `json:"enabled"`
	Leaving       bool       `json:"leaving"`
	Next          *time.Time `json:"nextAt"`
	Guests        []Copied   `json:"guests"`
	Left          []string   `json:"left"` // what could not be deleted yet
}

// The states of a guest that is copied.
const (
	Copying = "copying"
	Moved   = "moved"   // its copy took over
	Leaving = "leaving" // its copies are being deleted
)

// Copied is a guest of a plan with its last good copy.
type Copied struct {
	VMID  int    `json:"vmid"`
	Kind  string `json:"type"`
	Name  string `json:"name"`
	State string `json:"state"`
	Copy  *struct {
		Machine int       `json:"machine"`
		Node    string    `json:"node"`
		Taken   time.Time `json:"taken"`
		Late    bool      `json:"late"`
		Missing []string  `json:"missing"`
	} `json:"copy"`
	Last *CopyRun `json:"last"`
}

// CopyRun is one try to copy a guest.
type CopyRun struct {
	ID       string     `json:"id"`
	VMID     int        `json:"vmid"`
	Status   string     `json:"status"`
	By       *string    `json:"by"` // nil for the schedule
	Created  time.Time  `json:"createdAt"`
	Started  *time.Time `json:"startedAt"`
	Finished *time.Time `json:"finishedAt"`
	Size     *int64     `json:"size"`
	Error    *string    `json:"error"`
}

const replication = "/api/v1/replication/plans"

// Replication lists the plans with their guests.
func (c *Client) Replication(ctx context.Context) ([]ReplicationPlan, error) {
	return read[[]ReplicationPlan](ctx, c, replication)
}

// CopyRuns lists the last copies of a plan.
func (c *Client) CopyRuns(ctx context.Context, plan string) ([]CopyRun, error) {
	return read[[]CopyRun](ctx, c, replication+"/"+url.PathEscape(plan)+"/runs")
}

// SaveReplication makes or changes a plan. drop deletes the copies of guests
// that are no longer in it.
func (c *Client) SaveReplication(ctx context.Context, p ReplicationPlan, guests []int, drop bool) error {
	method, path := http.MethodPost, replication
	if p.ID != "" {
		method, path = http.MethodPut, replication+"/"+url.PathEscape(p.ID)
	}
	_, err := Send[struct{}](ctx, c, method, path, map[string]any{"name": p.Name, "source": p.Source, "sourceStorage": p.SourceStorage, "target": p.Target, "node": p.Node, "storage": p.Storage, "fetchStorage": p.FetchStorage,
		"firstNumber": p.First, "keep": p.Keep, "limitMinutes": p.Limit, "schedule": p.Schedule, "enabled": p.Enabled, "guests": append([]int{}, guests...), "drop": drop})
	return err
}

// DeleteReplication deletes a plan, and its copies too if they shall go.
func (c *Client) DeleteReplication(ctx context.Context, plan string, copies bool) error {
	path := replication + "/" + url.PathEscape(plan)
	if copies {
		path += "?copies=1"
	}
	_, err := Send[struct{}](ctx, c, http.MethodDelete, path, nil)
	return err
}

// CopyNow copies one guest of a plan, or all for 0.
func (c *Client) CopyNow(ctx context.Context, plan string, vmid int) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, replication+"/"+url.PathEscape(plan)+"/run", map[string]any{"vmid": vmid})
	return err
}

// CopyAgain goes on with a guest whose copy took over once.
func (c *Client) CopyAgain(ctx context.Context, plan string, vmid int) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, replication+"/"+url.PathEscape(plan)+"/guests/"+strconv.Itoa(vmid)+"/resume", nil)
	return err
}

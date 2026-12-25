package client

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// PastTask is a task of a cluster, over or running.
type PastTask struct {
	ID          string    `json:"id"`
	Start       time.Time `json:"ts"`
	Type        string    `json:"type"`
	Entity      string    `json:"entity"`
	VMID        string    `json:"vmid"`
	GuestName   string    `json:"guestName"`
	Node        string    `json:"node"`
	User        string    `json:"user"`
	Status      string    `json:"status"`
	Class       string    `json:"statusClass"` // ok, warning, error or running
	Duration    string    `json:"duration"`
	Cluster     string    `json:"connectionId"`
	ClusterName string    `json:"connectionName"`
	Initiator   *struct {
		Email string `json:"email"`
	} `json:"initiatedBy"`
}

// Who is the person behind a task, or the account in Proxmox.
func (t PastTask) Who() string {
	if t.Initiator != nil && t.Initiator.Email != "" {
		return t.Initiator.Email
	}
	return t.User
}

// TaskQuestion says which tasks to list. What is empty takes all.
type TaskQuestion struct {
	For     time.Duration // until now
	Family  string        // power, migration, ha, backup, snapshot or other
	Class   string
	Cluster string
	Search  string
	Page    int
}

// TaskPageSize is how many tasks a page has.
const TaskPageSize = 100

// TaskPage is one page of the history.
type TaskPage struct {
	Tasks []PastTask
	Total int
	// Cut says that a cluster has more tasks than fit.
	Cut bool
	// Silent are the clusters and nodes that did not answer.
	Silent []string
}

// PastTasks lists tasks, the newest first.
func (c *Client) PastTasks(ctx context.Context, q TaskQuestion) (out TaskPage, err error) {
	v := url.Values{"since": {strconv.FormatInt(time.Now().Add(-q.For).Unix(), 10)}, "page": {strconv.Itoa(q.Page)}, "pageSize": {strconv.Itoa(TaskPageSize)}}
	for name, value := range map[string]string{"families": q.Family, "status": q.Class, "connectionId": q.Cluster, "q": q.Search} {
		if value != "" {
			v.Set(name, value)
		}
	}
	a, err := sendWithin[struct {
		Data []PastTask
		Meta struct {
			Total       int
			Truncated   bool
			Unavailable []struct{ ConnectionName, Node string }
		}
	}](ctx, c, 2*time.Minute, http.MethodGet, "/api/v1/events/archive?"+v.Encode(), nil)
	out = TaskPage{Tasks: a.Data, Total: a.Meta.Total, Cut: a.Meta.Truncated}
	for _, s := range a.Meta.Unavailable {
		name := s.ConnectionName
		if s.Node != "" {
			name = s.Node + " in " + name
		}
		out.Silent = append(out.Silent, name)
	}
	return out, err
}

const keeping = "/api/v1/task-history/settings"

// TaskDays returns for how many days the server keeps its copy of tasks.
func (c *Client) TaskDays(ctx context.Context) (int, error) {
	v, err := read[struct{ Days int }](ctx, c, keeping)
	return v.Days, err
}

// SetTaskDays changes it.
func (c *Client) SetTaskDays(ctx context.Context, days int) error {
	_, err := Send[any](ctx, c, http.MethodPut, keeping, map[string]int{"days": days})
	return err
}

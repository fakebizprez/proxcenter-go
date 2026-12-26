package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Job is a backup job of a cluster.
type Job struct {
	Cluster     string `json:"-"`
	ClusterName string `json:"-"`
	ID          string `json:"id"`
	Enabled     bool   `json:"enabled"`
	Schedule    string `json:"schedule"`
	Storage     string `json:"storage"`
	Node        string `json:"node"` // or "" for all
	Mode        string `json:"mode"` // snapshot, suspend or stop
	Comment     string `json:"comment"`
	// Selects is all, include or pool.
	Selects  string   `json:"selectionMode"`
	Guests   []string `json:"vmids"`
	Excluded []string `json:"excludedVmids"`
	Pool     string   `json:"pool"`
	Keep     Keep     `json:"pruneBackups"`
	Next     int64    `json:"nextRun"`
	Last     *JobRun  `json:"-"`
}

// JobRun is what one run of a job did.
type JobRun struct {
	Start  int64  `json:"start"`
	End    *int64 `json:"end"`
	Status string `json:"status"` // ok, warning, partial, failed, post_step_failed or running
	Detail struct {
		Failed int    `json:"failed"`
		Total  int    `json:"total"`
		Reason string `json:"reason"`
	} `json:"statusDetail"`
}

// Periods are the names a retention can have, as Proxmox orders them.
var Periods = []string{"last", "hourly", "daily", "weekly", "monthly", "yearly"}

// Keep is how many backups stay for each period, as texts.
type Keep map[string]string

// UnmarshalJSON reads "keep-last=3,keep-daily=7" or an object of the same.
func (k *Keep) UnmarshalJSON(raw []byte) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	*k = Keep{}
	switch v := v.(type) {
	case string:
		for _, part := range strings.Split(v, ",") {
			if name, n, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
				(*k)[strings.TrimPrefix(name, "keep-")] = n
			}
		}
	case map[string]any:
		for name, n := range v {
			(*k)[strings.TrimPrefix(name, "keep-")] = fmt.Sprint(n)
		}
	}
	return nil
}

// Set adds a retention to a body.
func (k Keep) Set(body map[string]any) {
	for _, p := range Periods {
		if n := k[p]; n != "" {
			body["keep"+strings.ToUpper(p[:1])+p[1:]] = n
		}
	}
}

func jobs(cluster string) string {
	return "/api/v1/connections/" + url.PathEscape(cluster) + "/backup-jobs"
}

func (j Job) path() string { return jobs(j.Cluster) + "/" + url.PathEscape(j.ID) }

// Jobs lists the backup jobs of all clusters with their last run, and what
// could not be read.
func (c *Client) Jobs(ctx context.Context) (all []Job, missing []string, err error) {
	inv, err := c.Inventory(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	for _, cluster := range inv.Clusters {
		found, err := read[struct {
			Jobs []Job `json:"jobs"`
		}](ctx, c, jobs(cluster.ID))
		if SignedOut(err) {
			return nil, nil, err
		}
		if err != nil {
			missing = append(missing, cluster.Name+": "+err.Error())
			continue
		}
		past, err := read[struct {
			Jobs []struct {
				ID   string  `json:"jobId"`
				Last *JobRun `json:"lastRun"`
			} `json:"jobs"`
			Unreachable []string `json:"unreachableNodes"`
		}](ctx, c, jobs(cluster.ID)+"/runs")
		if err != nil {
			missing = append(missing, "earlier runs of "+cluster.Name+": "+err.Error())
		} else if len(past.Unreachable) > 0 {
			missing = append(missing, "earlier runs on "+strings.Join(past.Unreachable, ", "))
		}
		for _, j := range found.Jobs {
			j.Cluster, j.ClusterName = cluster.ID, cluster.Name
			for _, p := range past.Jobs {
				if p.ID == j.ID {
					j.Last = p.Last
				}
			}
			all = append(all, j)
		}
	}
	return all, missing, nil
}

// JobStorages lists the storages a backup job of a cluster can write to.
func (c *Client) JobStorages(ctx context.Context, cluster string) ([]string, error) {
	a, err := read[struct {
		Storages []struct {
			Name string `json:"name"`
		} `json:"storages"`
	}](ctx, c, jobs(cluster))
	var out []string
	for _, v := range a.Storages {
		out = append(out, v.Name)
	}
	return out, err
}

// AddJob makes a backup job. The settings have the names of the API.
func (c *Client) AddJob(ctx context.Context, o *Once, cluster string, settings map[string]any) error {
	what := "the new backup job"
	if name, _ := settings["comment"].(string); name != "" {
		what = "the backup job “" + name + "”"
	}
	_, err := SendOnce[struct{}](ctx, c, o, what, jobs(cluster), settings)
	return err
}

// ChangeJob changes the settings that are named and leaves the rest.
func (c *Client) ChangeJob(ctx context.Context, j Job, settings map[string]any) error {
	_, err := Send[struct{}](ctx, c, http.MethodPut, j.path(), settings)
	return err
}

// RunJob starts a job now.
func (c *Client) RunJob(ctx context.Context, j Job) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, j.path()+"?action=run", nil)
	return err
}

// DeleteJob deletes a job. Its backups stay.
func (c *Client) DeleteJob(ctx context.Context, j Job) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, j.path(), nil)
	return err
}

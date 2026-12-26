package lab

import (
	"cmp"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Backups sets the backup jobs of the cluster.
func (c *Cluster) Backups(jobs ...map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.jobs = nil
	for _, j := range jobs {
		c.jobs = append(c.jobs, maps.Clone(j))
	}
}

// Jobs returns the backup jobs.
func (c *Cluster) Jobs() []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []map[string]any
	for _, j := range c.jobs {
		out = append(out, maps.Clone(j))
	}
	return out
}

// Job changes the backup job with an id, as somebody else.
func (c *Cluster) Job(id string, f func(map[string]any)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(c.jobs[slices.IndexFunc(c.jobs, func(j obj) bool { return j["id"] == id })])
}

// backupJobs answers below /cluster/backup.
func (c *Cluster) backupJobs(method string, path []string, form url.Values) any {
	set := func(j obj) {
		for name, v := range fields(form) {
			j[name] = v
		}
		for _, name := range []string{"enabled", "all"} {
			if n, err := strconv.Atoi(form.Get(name)); err == nil {
				j[name] = n
			}
		}
		for name := range strings.SplitSeq(form.Get("delete"), ",") {
			delete(j, name)
		}
	}
	if len(path) == 0 {
		if method == "GET" {
			out := []any{}
			for _, j := range c.jobs {
				out = append(out, maps.Clone(j))
			}
			return out
		}
		c.made++
		j := obj{"id": cmp.Or(form.Get("id"), fmt.Sprintf("backup-%08x", c.made)), "type": "vzdump", "enabled": 1, "next-run": time.Now().Add(5 * time.Hour).Unix()}
		set(j)
		c.jobs = append(c.jobs, j)
		return nil
	}
	i := slices.IndexFunc(c.jobs, func(j obj) bool { return j["id"] == path[0] })
	switch {
	case i < 0:
		return refuse(500, "No such job '%s'", path[0])
	case method == "GET":
		return maps.Clone(c.jobs[i])
	case method == "PUT":
		set(c.jobs[i])
	default:
		c.jobs = slices.Delete(c.jobs, i, i+1)
	}
	return nil
}

// Ran writes down a task from some time ago, on the first node. It still runs when
// exit is empty. For a backup, command is what the first line of its log says that was
// started, and vmid is 0 for that of a job.
func (c *Cluster) Ran(kind string, vmid int, ago, took time.Duration, exit, command string) (upid string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.made++
	start := time.Now().Add(-ago).Unix()
	upid = fmt.Sprintf("UPID:%s:%08X:%08X:%08X:%s:%d:root@pam!lab:", c.nodes[0], c.made, c.made, start, kind, vmid)
	t := obj{"upid": upid, "node": c.nodes[0], "type": kind, "id": strconv.Itoa(vmid), "user": "root@pam!lab", "starttime": start, "status": "running"}
	if exit != "" {
		t["status"], t["exitstatus"], t["endtime"] = "stopped", exit, start+int64(took.Seconds())
	}
	c.tasks[upid] = t
	if command != "" {
		c.logs[upid] = "INFO: starting new backup job: " + command
	}
	return upid
}

// Forget takes tasks out of the lists, as hosts do after a while. Without any, all go.
func (c *Cluster) Forget(upids ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	maps.DeleteFunc(c.tasks, func(upid string, _ obj) bool { return len(upids) == 0 || slices.Contains(upids, upid) })
}

// log is a list of tasks, the newest first. There a task has its end as its state,
// and one that runs has none.
func (c *Cluster) log(fits func(obj) bool) []any {
	out := []any{}
	for _, t := range slices.SortedFunc(maps.Values(c.tasks), func(a, b obj) int {
		made := func(t obj) string { id := t["upid"].(string); return id[strings.Index(id[5:], ":"):] }
		return cmp.Or(cmp.Compare(b["starttime"].(int64), a["starttime"].(int64)), strings.Compare(made(b), made(a)))
	}) {
		if !fits(t) {
			continue
		}
		row := maps.Clone(t)
		if delete(row, "status"); t["endtime"] != nil {
			row["status"] = t["exitstatus"]
		}
		delete(row, "exitstatus")
		out = append(out, row)
	}
	return out
}

package k8snodes

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/coverage"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/k8sinfra"
	"github.com/fakebizprez/proxcenter-go/backend/pbs"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

type shownGuest struct {
	Connection     string  `json:"connectionId"`
	ConnectionName string  `json:"connectionName"`
	Host           string  `json:"pveNode"`
	VMID           int     `json:"vmid"`
	Name           string  `json:"name"`
	Type           string  `json:"type"`
	Status         *string `json:"status"`
}

// covered says whether a job of Proxmox backs up a guest, or why not.
type covered struct {
	Covered bool     `json:"covered"`
	Reason  string   `json:"reason,omitempty"`
	Jobs    []string `json:"jobIds"`
}

type nodeBackup struct {
	Node      string      `json:"node"`
	Guest     *shownGuest `json:"vm"`
	Unmatched string      `json:"unmatched,omitempty"`
	Coverage  *covered    `json:"coverage"`
	Latest    *pbs.Backup `json:"latest"`
}

// jobsOf returns the backup jobs of a connection, or nil when it does not answer.
func jobsOf(ctx context.Context, k *api.Kit, connection string) []tenant.Row {
	m := remember(k)
	if known, there := m.jobs.Get(connection + ":"); there {
		return known
	}
	jobs, err := read(ctx, k, connection, "/cluster/backup")
	age := 5 * time.Minute
	if err != nil {
		jobs, age = nil, again
	} else if jobs == nil {
		jobs = []tenant.Row{}
	}
	if ctx.Err() == nil {
		m.jobs.Put(connection+":", jobs, age)
	}
	return jobs
}

func coverageOf(g *Guest, jobs []tenant.Row, tag string) *covered {
	if jobs == nil {
		return &covered{Reason: "jobs_unreadable", Jobs: []string{}}
	}
	reason, ids := coverage.Jobs(g.Node, g.id(), g.Pool, jobs)
	if reason != "" && tag != "" && slices.ContainsFunc(g.Tags, func(t string) bool { return strings.ToLower(t) == tag }) {
		return &covered{Reason: "opted_out", Jobs: []string{}}
	}
	return &covered{reason == "", reason, ids}
}

// showBackups tells which guests behind the nodes are backed up, and how many
// volumes of the cluster are disks which those backups leave out.
func showBackups(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	if _, err := c.Scope("backup.view"); err != nil {
		return err
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	var nodes []string
	disks := 0
	if err := k8sfind.All(
		func() (err error) { nodes, err = names(c.Context(), client); return err },
		func() error { // without the volumes there is only no note about them
			list, _ := client.List(c.Context(), "/api/v1/persistentvolumes", nil)
			for _, pv := range list.Items {
				if k8s.Text(pv, "spec", "csi", "driver") == k8sinfra.Driver {
					disks++
				}
			}
			return nil
		}); err != nil {
		return k8s.Refuse(err)
	}
	links, err := Links(c, cl.ID, nodes)
	if err != nil {
		return err
	}
	saved, _, err := settings.Get(c.Context(), c.DB, "alert_thresholds", c.Caller.Tenant)
	if err != nil {
		return err
	}
	tag := coverage.OptOutTag(saved)
	v, err := ViewOf(c)
	if err != nil {
		return err
	}
	_, masked := v.infra.Mask()

	var connections []string
	var machines []pbs.Machine
	var of []int // the node of each machine
	out := make([]nodeBackup, len(links))
	for i, l := range links {
		out[i] = nodeBackup{Node: l.Node, Unmatched: l.Reason}
		g := l.guest
		if g == nil {
			continue
		}
		out[i].Guest = &shownGuest{Connection: g.Connection, ConnectionName: g.ConnectionName, Host: g.Node, VMID: g.VMID, Name: g.Name, Type: g.Type}
		if g.Status != "" {
			out[i].Guest.Status = &g.Status
		}
		if !v.May("backup.view", *g) {
			continue
		}
		machines, of = append(machines, pbs.Machine{Connection: g.Connection, ConnectionName: g.ConnectionName, VMID: g.id(), Container: g.Type == "lxc"}), append(of, i)
		if !slices.Contains(connections, g.Connection) {
			connections = append(connections, g.Connection)
		}
	}
	jobs := make([][]tenant.Row, len(connections))
	k8sfind.Each(len(connections), 8, func(i int) { jobs[i] = jobsOf(c.Context(), c.Kit, connections[i]) })
	var newest []*pbs.Backup
	if len(machines) > 0 {
		if newest, err = pbs.Newest(c, machines); err != nil {
			return err
		}
	}
	for n, i := range of {
		g := links[i].guest
		out[i].Latest, out[i].Coverage = newest[n], coverageOf(g, jobs[slices.Index(connections, g.Connection)], tag)
		if masked { // the jobs are the provider's
			out[i].Coverage.Jobs = []string{}
		}
	}
	c.W.Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusOK, map[string]any{"nodes": out, "pending": false, "excludeTag": tag, "csiVolumes": disks})
}

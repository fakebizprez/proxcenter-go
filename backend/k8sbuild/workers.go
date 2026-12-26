package k8sbuild

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sbricks"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// place is a machine as the app shows it.
type place struct {
	Name    string `json:"name"`
	Role    string `json:"role"`
	Node    string `json:"node"`
	VMID    int    `json:"vmid"`
	Address string `json:"address"`
	State   string `json:"state"`
}

// built is a cluster that ProxCenter built.
type built struct {
	*k8s.Cluster
	build    string
	layout   Layout
	machines []place
}

var errNotBuilt = conflict("not_built_here")

// find returns the cluster in the path, or errNotBuilt when its machines were made
// by someone else.
func find(c *api.Call, permission string) (*built, error) {
	cl, err := k8s.Open(c, permission)
	if err != nil {
		return nil, err
	}
	b := &built{Cluster: cl}
	err = c.DB.QueryRow(c.Context(), `SELECT id, layout FROM k8s_builds WHERE cluster_id = $1 AND tenant_id = $2`, cl.ID, cl.Tenant).Scan(&b.build, &b.layout)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, errNotBuilt
	}
	if err != nil {
		return nil, err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT name, role, node, vmid, address, state FROM k8s_machines WHERE build_id = $1 ORDER BY role, length(name), name`, b.build)
	if err != nil {
		return nil, err
	}
	b.machines, err = pgx.CollectRows(rows, pgx.RowToStructByPos[place])
	return b, err
}

// lock is what a run holds that works on the machines of a cluster.
func lock(cluster string) string { return "cluster:" + cluster }

// Working says which run works on the machines of a cluster, "" for none.
func Working(c *api.Call, cluster string) (string, error) {
	return k8sruns.Of(c.Kit).Busy(c.Context(), lock(cluster))
}

// showWorkers shows the machines of a cluster. It only reads the database.
func showWorkers(c *api.Call) error {
	b, err := find(c, k8s.View)
	if err == errNotBuilt {
		return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"built": false, "machines": []place{}}})
	}
	if err != nil {
		return err
	}
	run, err := Working(c, b.ID)
	if err != nil {
		return err
	}
	spans, err := k8sbricks.HandsOut(c.Context(), c.DB, &b.Row)
	if err != nil {
		return err
	}
	l := b.layout
	out := map[string]any{"built": true, "connectionId": l.Connection, "machines": b.machines, "size": l.Workers, "cidr": l.CIDR, "gateway": l.Gateway, "vip": l.VIP, "storage": l.Storage, "bridge": l.Bridge, "vlan": l.VLAN,
		"runId": run, "mostAtOnce": mostAtOnce, "canChange": k8s.Can(c, k8s.Manage, b.ID) == nil && provisions(c, l.Connection) == nil}
	if len(spans) > 0 {
		var all []string
		for _, s := range spans {
			all = append(all, s.String())
		}
		out["balancerRange"] = strings.Join(all, ", ")
	}
	return c.JSON(http.StatusOK, map[string]any{"data": out})
}

type workersPlan struct {
	Size     Size    `json:"size"`
	Machines []Place `json:"machines"`
}

func addWorkers(c *api.Call) error {
	b, err := find(c, k8s.Manage)
	if err != nil {
		return err
	}
	if err := provisions(c, b.layout.Connection, "vm.create", "vm.delete"); err != nil {
		return err
	}
	var p workersPlan
	if err := json.NewDecoder(http.MaxBytesReader(c.W, c.R.Body, 1<<20)).Decode(&p); err != nil {
		return bad("invalid_request")
	}
	workers, next, addresses := 0, 1, []string{}
	for _, m := range b.machines {
		addresses = append(addresses, m.Address)
		if m.Role == worker {
			workers++
			if n, err := strconv.Atoi(m.Name[strings.LastIndex(m.Name, "-")+1:]); err == nil {
				next = max(next, n+1)
			}
		}
	}
	if len(p.Machines) == 0 || len(p.Machines) > mostAtOnce || workers+len(p.Machines) > mostWorkers {
		return wrong("machines")
	}
	if err := p.Size.check("size", b.layout.Workers); err != nil {
		return err
	}
	in, _ := network(b.layout.CIDR)
	l := b.layout
	if err := l.places(in, p.Machines, addresses); err != nil {
		return err
	}
	spans, err := k8sbricks.HandsOut(c.Context(), c.DB, &b.Row)
	if err != nil {
		return err
	}
	for i := range p.Machines {
		m := &p.Machines[i]
		if a, err := netip.ParseAddr(m.Address); err == nil && slices.ContainsFunc(spans, func(s k8sbricks.Span) bool { return s.Has(a) }) {
			return refuse(http.StatusConflict, "address_of_balancer", map[string]any{"address": m.Address})
		}
		m.Role, m.Name = worker, b.layout.Name+"-worker-"+strconv.Itoa(next+i)
	}
	l.Machines = p.Machines
	if err := l.fits(c); err != nil {
		return err
	}
	hosts, err := newHostKeys(l.names())
	if err != nil {
		return err
	}
	return b.start(c, k8sruns.New{Kind: "workers", Title: "Add " + count(len(p.Machines), "worker"), Plan: p, Secret: hosts, Steps: []k8sruns.Step{
		{Key: "image", Title: "Get the image"}, {Key: "machines", Title: "Make " + count(len(p.Machines), "machine")}, {Key: "boot", Title: "Wait until the machines have started"}, {Key: "join", Title: "Let them join the cluster"},
	}}, "workers_add", map[string]any{"machines": l.names()}, func(tx pgx.Tx, run string) error { return plan(c.Context(), tx, b.build, run, &l, p.Machines) })
}

// start begins a run that works on the machines of the cluster.
func (b *built) start(c *api.Call, n k8sruns.New, action string, details map[string]any, before func(tx pgx.Tx, run string) error) error {
	n.ID, n.Target, n.Lock, n.Cluster = ids.UUID(), b.Name, lock(b.ID), b.ID
	var first func(pgx.Tx) error
	if before != nil {
		first = func(tx pgx.Tx) error { return before(tx, n.ID) }
	}
	if _, err := k8sruns.Of(c.Kit).Start(c, n, first); err != nil {
		return err
	}
	details["run"] = n.ID
	if err := k8s.Record(c, audit.Entry{Action: action, ResourceType: "kubernetesCluster", ResourceID: b.ID, ResourceName: b.Name, Details: details}); err != nil {
		return err
	}
	return k8sruns.Started(c, n.ID)
}

// mayWork checks the rights to let a run go on that works on the machines of a
// cluster, or to undo it.
func mayWork(do, undo string) func(*api.Call, *k8sruns.View, bool) error {
	return func(c *api.Call, v *k8sruns.View, back bool) error {
		if v.Cluster == nil {
			return k8s.Denied(k8s.Manage)
		}
		if err := k8s.Can(c, k8s.Manage, *v.Cluster); err != nil {
			return err
		}
		var connection string
		if err := c.DB.QueryRow(c.Context(), `SELECT connection_id FROM k8s_builds WHERE cluster_id = $1 AND tenant_id = $2`, *v.Cluster, c.Caller.Tenant).Scan(&connection); err != nil {
			return err
		}
		if back {
			return provisions(c, connection, undo)
		}
		return provisions(c, connection, do)
	}
}

// changing opens the cluster that a run changes.
func changing(r *k8sruns.Run) (*site, error) {
	var build string
	if err := r.DB.QueryRow(r.Context(), `SELECT id FROM k8s_builds WHERE cluster_id = $1`, r.Cluster).Scan(&build); err != nil {
		return nil, err
	}
	return open(r, build)
}

func doWorkers(r *k8sruns.Run, step string) error {
	s, err := changing(r)
	if err != nil {
		return err
	}
	var p workersPlan
	if err := r.Plan(&p); err != nil {
		return err
	}
	s.layout.Workers = p.Size
	mine := s.of(r.ID)
	switch step {
	case "image":
		addresses := []string{}
		for _, m := range mine {
			if m.State == planned {
				addresses = append(addresses, m.Address)
			}
		}
		if used := s.answering(addresses); len(used) > 0 {
			return fmt.Errorf("something has %s already", strings.Join(used, ", "))
		}
		return s.images(mine)
	case "machines":
		return s.make(mine)
	case "boot":
		return s.boot(mine)
	case "join":
		if err := s.join(mine); err != nil {
			return err
		}
		return pgx.BeginFunc(r.Through(), r.DB, func(tx pgx.Tx) error {
			for _, m := range mine {
				if err := recorded(r.Through(), tx, s.cluster, m); err != nil {
					return err
				}
			}
			return nil
		})
	}
	return fmt.Errorf("no step %q", step)
}

// undoWorkers takes the new nodes out of the cluster, and then their machines.
func undoWorkers(r *k8sruns.Run, step string) error {
	s, err := changing(r)
	if err != nil {
		return err
	}
	mine := s.of(r.ID)
	switch step {
	case "join":
		client, err := s.kube()
		if err != nil {
			return err
		}
		for _, m := range mine {
			if _, err := s.cordon(client, m.Name, true); k8s.IsNotFound(err) {
				continue
			} else if err != nil {
				return err
			}
			if err := s.drain(client, m.Name); err != nil {
				return err
			}
			if err := client.Delete(r.Through(), k8s.Path(nodesPath, m.Name)); err != nil && !k8s.IsNotFound(err) {
				return err
			}
		}
	case "machines":
		return s.destroy(mine)
	}
	return nil
}

type removePlan struct {
	Name string `json:"name"`
}

// removeWorker takes a worker away, with its machine and all that is only there.
func removeWorker(c *api.Call) error {
	b, err := find(c, k8s.Manage)
	if err != nil {
		return err
	}
	if err := provisions(c, b.layout.Connection, "vm.delete"); err != nil {
		return err
	}
	q := c.R.URL.Query()
	name := q.Get("name")
	i := slices.IndexFunc(b.machines, func(m place) bool { return m.Name == name && m.Role == worker })
	if i < 0 {
		return api.Refuse(http.StatusNotFound, "worker_not_found")
	}
	if q.Get("confirm") != name {
		return bad("confirm_mismatch")
	}
	return b.start(c, k8sruns.New{Kind: "worker-gone", Title: "Remove the worker " + name, Plan: removePlan{name}, Steps: []k8sruns.Step{
		{Key: "drain", Title: "Move its pods to other nodes"}, {Key: "leave", Title: "Take it out of the cluster"}, {Key: "destroy", Title: "Destroy its machine"},
	}}, "workers_remove", map[string]any{"worker": name, "vmid": b.machines[i].VMID}, nil)
}

func doRemove(r *k8sruns.Run, step string) error {
	s, err := changing(r)
	if err != nil {
		return err
	}
	var p removePlan
	if err := r.Plan(&p); err != nil {
		return err
	}
	m := s.named(p.Name)
	if m == nil { // an earlier try got to the end
		return nil
	}
	if step == "destroy" {
		return s.destroy([]*machine{m})
	}
	client, err := s.kube()
	if err != nil {
		return err
	}
	if step == "drain" {
		if _, err := s.find(m); err != nil { // before the cluster loses anything
			return fmt.Errorf("the machine %d: %w", m.VMID, err)
		}
		_, err := s.cordon(client, m.Name, true)
		if err == nil {
			err = s.drain(client, m.Name)
		}
		if k8s.IsNotFound(err) {
			return nil
		}
		return err
	}
	// The machine stops first: k3s on it would bring the node back.
	if g, err := s.find(m); err != nil {
		return err
	} else if g != nil && g.status != "stopped" {
		raw, err := s.pve(http.MethodPost, "/nodes/"+url.PathEscape(g.node)+"/qemu/"+strconv.Itoa(m.VMID)+"/status/stop", nil)
		if err != nil && !proxmox.MaybeDone(err) {
			return err
		}
		if err := s.done(g.node, raw, 0); err != nil {
			return err
		}
	}
	if err := client.Delete(r.Through(), k8s.Path(nodesPath, m.Name)); err != nil && !k8s.IsNotFound(err) {
		return err
	}
	s.Say("%s is not in the cluster any more.", m.Name)
	return nil
}

package k8sbuild

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8saccess"
	"github.com/fakebizprez/proxcenter-go/backend/k8setcd"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/k8stargets"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const (
	mayRestore = "backup.restore"
	mayErase   = "backup.delete"
)

// etcdPlan is what a run does with the database of a cluster.
type etcdPlan struct {
	Op       string        `json:"op"` // settings, snapshot, delete, restore or rebuild
	Settings *etcdSettings `json:"settings,omitempty"`
	Snapshot string        `json:"snapshot,omitempty"` // its name
	Node     string        `json:"node,omitempty"`     // that has it
	Target   string        `json:"target,omitempty"`   // the S3 target that has it
}

type etcdSettings struct {
	Cron    string `json:"scheduleCron"`
	Kept    int    `json:"retention"`
	KeptS3  int    `json:"s3Retention"`
	Target  string `json:"targetId"`
	Changed string `json:"by"` // the user
}

var cronField = regexp.MustCompile(`^[0-9*/,-]{1,20}$`)

func validCron(s string) bool {
	f := strings.Fields(s)
	return len(f) == 5 && strings.Join(f, " ") == s && !slices.ContainsFunc(f, func(one string) bool { return !cronField.MatchString(one) })
}

// saveEtcd changes when k3s takes snapshots and where they go.
func saveEtcd(c *api.Call) error {
	b, err := find(c, k8s.Manage)
	if err != nil {
		return err
	}
	body := k8s.Body(c)
	number := func(key string) int {
		n, _ := body[key].(json.Number)
		f, err := n.Float64()
		if err != nil || f != math.Trunc(f) || f < 1 || f > 100 {
			return 0
		}
		return int(f)
	}
	s := etcdSettings{k8s.Text(body, "scheduleCron"), number("retention"), number("s3Retention"), k8s.Text(body, "targetId"), c.Caller.UserID}
	if !validCron(s.Cron) || s.Kept == 0 || s.KeptS3 == 0 {
		return bad("invalid_settings")
	}
	details := map[string]any{"scheduleCron": s.Cron, "retention": s.Kept, "s3Retention": s.KeptS3, "targetId": s.Target}
	steps := []k8sruns.Step{}
	if s.Target != "" {
		// The targets belong to the tenant, and the keys of one go into the cluster.
		if err := c.CanGlobally(k8s.Manage); err != nil {
			return err
		}
		if _, err := k8stargets.Find(c, c.DB, s.Target); err != nil {
			if _, gone := isRefusal(err); gone {
				return api.Refuse(http.StatusNotFound, "target_not_found")
			}
			return err
		}
		if err := k8stargets.NotOfDatabases(c, s.Target); err != nil {
			return err
		}
		steps = append(steps, k8sruns.Step{Key: "keys", Title: "Write the keys of the storage"})
	}
	for _, m := range b.machines {
		if m.Role == server {
			steps = append(steps, k8sruns.Step{Key: "server:" + m.Name, Title: "Tell " + m.Name})
		}
	}
	steps = append(steps, k8sruns.Step{Key: "note", Title: "Note the settings"})
	return b.start(c, k8sruns.New{Kind: "etcd", Title: "Change the snapshots of etcd", Plan: etcdPlan{Op: "settings", Settings: &s}, Steps: steps}, "etcd_settings", details, nil)
}

func takeSnapshot(c *api.Call) error {
	b, err := find(c, k8s.Manage)
	if err != nil {
		return err
	}
	return b.start(c, k8sruns.New{Kind: "etcd", Title: "Take a snapshot of etcd", Plan: etcdPlan{Op: "snapshot"}, Steps: []k8sruns.Step{{Key: "snapshot", Title: "Take the snapshot"}}}, "etcd_snapshot", map[string]any{}, nil)
}

// snapshotOf finds a snapshot by its id: in the cluster, or in the bucket when the
// cluster does not answer or does not know it.
func (b *built) snapshotOf(c *api.Call, id string) (k8setcd.Snapshot, string, error) {
	target := ""
	if err := c.DB.QueryRow(c.Context(), `SELECT coalesce(target_id, '') FROM k8s_etcd_settings WHERE cluster_id = $1`, b.ID).Scan(&target); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return k8setcd.Snapshot{}, "", err
	}
	all, failed := k8setcd.Snapshots(c.Context(), b.Cluster)
	if target != "" && !slices.ContainsFunc(all, func(s k8setcd.Snapshot) bool { return s.ID == id }) {
		more, code, err := k8setcd.Stored(c, b.Cluster, target)
		if err != nil {
			return k8setcd.Snapshot{}, "", err
		}
		if code == "" {
			failed = nil
		}
		all = append(all, more...)
	}
	if i := slices.IndexFunc(all, func(s k8setcd.Snapshot) bool { return s.ID == id }); i >= 0 {
		if s := all[i]; snapshotForm.MatchString(s.Name) {
			return s, target, nil
		}
	}
	if failed != nil {
		return k8setcd.Snapshot{}, "", api.Refuse(http.StatusBadGateway, "cluster_unreachable")
	}
	return k8setcd.Snapshot{}, "", api.Refuse(http.StatusNotFound, "snapshot_not_found")
}

// Its name goes into a command and a path.
var snapshotForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

func (b *built) first() string {
	for _, m := range b.machines {
		if m.Role == server {
			return m.Name
		}
	}
	return ""
}

func deleteSnapshot(c *api.Call) error {
	b, err := find(c, k8s.Manage)
	if err != nil {
		return err
	}
	if err := k8s.Can(c, mayErase, b.ID); err != nil {
		return err
	}
	q := c.R.URL.Query()
	s, _, err := b.snapshotOf(c, q.Get("snapshot"))
	if err != nil {
		return err
	}
	if q.Get("confirm") != s.Name {
		return bad("confirm_mismatch")
	}
	node := s.Node
	if !slices.ContainsFunc(b.machines, func(m place) bool { return m.Name == node && m.Role == server }) {
		node = b.first()
	}
	return b.start(c, k8sruns.New{Kind: "etcd", Title: "Delete a snapshot of etcd", Plan: etcdPlan{Op: "delete", Snapshot: s.Name, Node: node}, Steps: []k8sruns.Step{{Key: "delete", Title: "Delete " + s.Name}}},
		"etcd_snapshot_delete", map[string]any{"snapshot": s.Name, "location": s.Location}, nil)
}

// back is what restore and rebuild ask of the caller: the name of the cluster, the
// password and the second factor. A refusal leaves a row.
func back(c *api.Call, b *built, body k8s.Object, what string) error {
	no := func(code string, status int) error {
		if err := k8s.Record(c, audit.Entry{Action: what, ResourceType: "kubernetesEtcdSnapshot", ResourceID: b.ID, ResourceName: b.Name, Status: audit.Failure,
			Details: map[string]any{"snapshot": k8s.Text(body, "snapshot"), "error": code}}); err != nil {
			return err
		}
		return api.Refuse(status, code)
	}
	if k8s.Text(body, "confirm") != b.Name {
		return no("confirm_mismatch", http.StatusBadRequest)
	}
	code, status, err := k8saccess.Confirmed(c, body)
	if code != "" {
		return no(code, status)
	}
	return err
}

func restoreSnapshot(c *api.Call) error {
	b, err := find(c, k8s.Manage)
	if err != nil {
		return err
	}
	if err := k8s.Can(c, mayRestore, b.ID); err != nil {
		return err
	}
	body := k8s.Body(c)
	if err := back(c, b, body, "restore"); err != nil {
		return err
	}
	s, target, err := b.snapshotOf(c, k8s.Text(body, "snapshot"))
	if err != nil {
		return err
	}
	p := etcdPlan{Op: "restore", Snapshot: s.Name, Node: s.Node}
	if s.Location == "s3" {
		if p.Target = target; target == "" {
			return conflict("target_not_found")
		}
	} else if s.Node != b.first() {
		return conflict("snapshot_not_on_first_server")
	}
	steps := []k8sruns.Step{}
	if p.Target != "" {
		steps = append(steps, k8sruns.Step{Key: "look", Title: "Read the snapshot"})
	}
	steps = append(steps, k8sruns.Step{Key: "stop", Title: "Stop the servers"}, k8sruns.Step{Key: "reset", Title: "Put etcd back on the snapshot"}, k8sruns.Step{Key: "first", Title: "Start the first server"})
	for _, m := range b.machines {
		if m.Role == server && m.Name != b.first() {
			steps = append(steps, k8sruns.Step{Key: "again:" + m.Name, Title: "Let " + m.Name + " join again"})
		}
	}
	steps = append(steps, k8sruns.Step{Key: "nodes", Title: "Wait until all nodes are ready"})
	return b.start(c, k8sruns.New{Kind: "etcd", Title: "Restore etcd", Plan: p, Steps: steps}, "etcd_restore", map[string]any{"snapshot": s.Name, "location": s.Location}, nil)
}

// rebuild destroys every machine of a cluster and makes it again from a snapshot in
// S3.
func rebuild(c *api.Call) error {
	b, err := find(c, k8s.Manage)
	if err != nil {
		return err
	}
	if err := k8s.Can(c, mayRestore, b.ID); err != nil {
		return err
	}
	if err := provisions(c, b.layout.Connection, "vm.create", "vm.delete"); err != nil {
		return err
	}
	body := k8s.Body(c)
	if err := back(c, b, body, "rebuild"); err != nil {
		return err
	}
	s, target, err := b.snapshotOf(c, k8s.Text(body, "snapshot"))
	if err != nil {
		return err
	}
	// One on a server would go with it.
	if s.Location != "s3" || target == "" {
		return conflict("snapshot_not_in_s3")
	}
	conn, err := c.PVE(b.layout.Connection)
	if err != nil {
		return err
	}
	nodes, err := proxmox.NodesOn(c.Context(), c.Proxmox, conn)
	if err != nil {
		return err
	}
	names := []string{}
	for _, m := range b.machines {
		if names = append(names, m.Name); !nodes[m.Node] {
			return refuse(http.StatusConflict, "node_offline", map[string]any{"node": m.Node})
		}
	}
	hosts, err := newHostKeys(names)
	if err != nil {
		return err
	}
	return b.start(c, k8sruns.New{Kind: "rebuild", Title: "Rebuild the cluster", Plan: etcdPlan{Op: "rebuild", Snapshot: s.Name, Target: target}, Secret: hosts, Steps: []k8sruns.Step{
		{Key: "look", Title: "Read the snapshot"}, {Key: "destroy", Title: "Destroy " + count(len(names), "machine")}, {Key: "image", Title: "Get the image"}, {Key: "machines", Title: "Make them again"},
		{Key: "boot", Title: "Wait until they have started"}, {Key: "reset", Title: "Put etcd back on the snapshot"}, {Key: "first", Title: "Start the first server"},
		{Key: "join", Title: "Let the other machines join"}, {Key: "nodes", Title: "Wait until all nodes are ready"},
	}}, "etcd_rebuild", map[string]any{"snapshot": s.Name, "machines": names}, nil)
}

// mayEtcd checks the rights to let such a run go on.
func mayEtcd(c *api.Call, v *k8sruns.View, _ bool) error {
	if v.Cluster == nil {
		return k8s.Denied(k8s.Manage)
	}
	if err := k8s.Can(c, k8s.Manage, *v.Cluster); err != nil {
		return err
	}
	var op string
	if err := c.DB.QueryRow(c.Context(), `SELECT plan->>'op' FROM k8s_runs WHERE id = $1`, v.ID).Scan(&op); err != nil {
		return err
	}
	switch op {
	case "restore":
		return k8s.Can(c, mayRestore, *v.Cluster)
	case "delete":
		return k8s.Can(c, mayErase, *v.Cluster)
	case "settings": // the target may give its keys away
		return c.CanGlobally(k8s.Manage)
	}
	return nil
}

func mayRebuild(c *api.Call, v *k8sruns.View, undo bool) error {
	if err := mayWork("vm.create", "")(c, v, undo); err != nil {
		return err
	}
	if err := mayWork("vm.delete", "")(c, v, undo); err != nil {
		return err
	}
	return k8s.Can(c, mayRestore, *v.Cluster)
}

func (s *site) snapshot(name string) error {
	return s.on(s.servers()[0], func(o *onMachine) error {
		out, err := o.do(snapshot, "", name)
		if err != nil {
			return fmt.Errorf("%w %s", err, lastLine(out))
		}
		s.Say("%s", lastLine(out))
		return nil
	})
}

func lastLine(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func doEtcd(r *k8sruns.Run, step string) error {
	s, err := changing(r)
	if err != nil {
		return err
	}
	var p etcdPlan
	if err := r.Plan(&p); err != nil {
		return err
	}
	if name, ok := strings.CutPrefix(step, "server:"); ok {
		return s.schedule(name, p.Settings)
	}
	if name, ok := strings.CutPrefix(step, "again:"); ok {
		return s.again(name)
	}
	switch step {
	case "keys":
		t, err := k8stargets.Find(r.Call, r.DB, p.Settings.Target)
		if err != nil {
			return errors.New("the storage for snapshots is gone")
		}
		r.Hide(t.Secret)
		cl, err := k8s.Load(r.Call, s.cluster)
		if err != nil {
			return err
		}
		client, err := cl.Client()
		if err != nil {
			return err
		}
		_, err = client.WriteSecret(r.Through(), t.SnapshotSecret(cl, p.Settings.KeptS3))
		return err
	case "note":
		e := p.Settings
		_, err := r.DB.Exec(r.Through(), `INSERT INTO k8s_etcd_settings (cluster_id, tenant_id, schedule_cron, retention, s3_retention, target_id, updated_by, updated_at) VALUES ($1, $2, $3, $4, $5, nullif($6, ''), nullif($7, ''), $8)
			ON CONFLICT (cluster_id) DO UPDATE SET schedule_cron = excluded.schedule_cron, retention = excluded.retention, s3_retention = excluded.s3_retention, target_id = excluded.target_id, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			s.cluster, r.Caller.Tenant, e.Cron, e.Kept, e.KeptS3, e.Target, e.Changed, time.Now().UTC())
		return err
	case "snapshot":
		return s.snapshot("pxc-manual")
	case "delete":
		m := s.named(p.Node)
		if m == nil {
			return errors.New("the server that has it is gone")
		}
		return s.on(m, func(o *onMachine) error {
			out, err := o.do(unsnapshot, "", p.Snapshot)
			if err != nil {
				return fmt.Errorf("%w %s", err, lastLine(out))
			}
			s.Say("%s", lastLine(out))
			return nil
		})
	case "look":
		return s.tryOut(p)
	case "stop":
		for _, m := range slices.Backward(s.servers()) {
			if err := s.on(m, func(o *onMachine) error { _, err := o.do(stop, "", "k3s"); return err }); err != nil {
				return err
			}
			s.Say("k3s on %s has stopped.", m.Name)
		}
		return nil
	case "reset":
		return s.on(s.servers()[0], func(o *onMachine) error { return s.reset(o, p) })
	case "first":
		return s.on(s.servers()[0], func(o *onMachine) error {
			if _, err := o.do(restart, "", "k3s"); err != nil {
				return err
			}
			if err := s.answers(o); err != nil {
				return err
			}
			return s.up(o, o.Name)
		})
	case "nodes":
		return s.allReady()
	}
	return fmt.Errorf("no step %q", step)
}

// schedule writes the settings of the snapshots on a server and restarts k3s.
func (s *site) schedule(name string, e *etcdSettings) error {
	m := s.named(name)
	if m == nil {
		return fmt.Errorf("%s is not a machine of the cluster any more", name)
	}
	config := map[string]any{"etcd-snapshot-schedule-cron": e.Cron, "etcd-snapshot-retention": e.Kept}
	if e.Target != "" {
		config["etcd-s3"], config["etcd-s3-config-secret"] = true, "pxc-etcd-s3"
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return err
	}
	return s.on(m, func(o *onMachine) error {
		if _, err := o.do(write, string(raw)+"\n", etcdFile); err != nil {
			return err
		}
		if _, err := o.do(restart, "", "k3s"); err != nil {
			return err
		}
		if err := s.answers(o); err != nil {
			return err
		}
		return s.up(o, o.Name)
	})
}

// running succeeds when a server works again after a restart.
var running = nodessh.Script{Name: "pxc-running", Text: `set -eu
systemctl is-active --quiet k3s
exec /usr/local/bin/k3s kubectl get --raw /readyz`}

func (s *site) answers(o *onMachine) error {
	if err := s.Sleep(s.net.Pause); err != nil { // the old one may still answer
		return err
	}
	return s.Until(15*time.Minute, s.net.Pause, "k3s on "+o.Name+" did not start", func() (bool, error) {
		out, err := o.do(running, "")
		return err == nil && strings.TrimSpace(out) == "ok", nil
	})
}

// tryOut reads the whole snapshot from the bucket before anything is stopped or
// destroyed for it.
func (s *site) tryOut(p etcdPlan) error {
	t, err := k8stargets.Find(s.Call, s.DB, p.Target)
	if err != nil {
		return errors.New("the storage with the snapshot is gone")
	}
	s.Hide(t.Secret)
	cl, err := k8s.Load(s.Call, s.cluster)
	if err != nil {
		return err
	}
	begins, size, problem, err := t.Try(s.Context(), s.Call, t.ClusterFolder(cl)+"/"+p.Snapshot, 32)
	if err != nil {
		return err
	}
	if problem != "" {
		return fmt.Errorf("the snapshot %s cannot be read from “%s”: %s", p.Snapshot, t.Name, problem)
	}
	if !isSnapshot(begins) {
		return fmt.Errorf("%s in “%s” is not a snapshot of etcd", p.Snapshot, t.Name)
	}
	s.Say("The snapshot can be read. It has %d MB.", (size+999_999)/1_000_000)
	return nil
}

// isSnapshot looks at how a file begins: with the first page of a bolt database, or
// as an archive with one.
func isSnapshot(begins []byte) bool {
	bolt := []byte{0xED, 0xDA, 0x0C, 0xED}
	return len(begins) >= 20 && bytes.Equal(begins[16:20], bolt) || bytes.HasPrefix(begins, []byte("PK\x03\x04"))
}

// reset puts etcd back on the snapshot, on a server where k3s is stopped.
func (s *site) reset(o *onMachine, p etcdPlan) error {
	path := "/var/lib/rancher/k3s/server/db/snapshots/" + p.Snapshot
	extra := map[string]any{"etcd-s3": false} // the settings of the snapshots may turn it on
	if p.Target != "" {
		t, err := k8stargets.Find(s.Call, s.DB, p.Target)
		if err != nil {
			return errors.New("the storage with the snapshot is gone")
		}
		s.Hide(t.Secret)
		cl, err := k8s.Load(s.Call, s.cluster)
		if err != nil {
			return err
		}
		// The Secret in the cluster cannot be read while the cluster is down.
		path, extra = p.Snapshot, map[string]any{"etcd-s3": true}
		for key, v := range k8s.Texts(t.SnapshotSecret(cl, 1), "stringData") {
			switch key {
			case "etcd-s3-retention":
			case "etcd-s3-insecure", "etcd-s3-skip-ssl-verify":
				extra[key] = v == "true"
			default:
				extra[key] = v
			}
		}
	}
	raw, err := json.Marshal(extra)
	if err != nil {
		return err
	}
	out, err := o.do(reset, string(raw)+"\n", path)
	if err != nil {
		return fmt.Errorf("%w %s", err, lastLine(out))
	}
	if !strings.Contains(out, "has been reset") {
		return fmt.Errorf("k3s did not say that etcd is back: %s", lastLine(out))
	}
	s.Say("etcd on %s is back on %s.", o.Name, p.Snapshot)
	return nil
}

// again lets a server join with an empty database, after the first one was put
// back.
func (s *site) again(name string) error {
	m := s.named(name)
	if m == nil {
		return fmt.Errorf("%s is not a machine of the cluster any more", name)
	}
	if err := s.on(m, func(o *onMachine) error {
		if _, err := o.do(forget, ""); err != nil {
			return err
		}
		if _, err := o.do(restart, "", "k3s"); err != nil {
			return err
		}
		return s.answers(o)
	}); err != nil {
		return err
	}
	return s.on(s.servers()[0], func(o *onMachine) error { return s.up(o, m.Name) })
}

// allReady waits for every machine, as the first server sees them.
func (s *site) allReady() error {
	return s.on(s.servers()[0], func(o *onMachine) error {
		for _, m := range s.machines {
			if err := s.up(o, m.Name); err != nil {
				return err
			}
		}
		return nil
	})
}

func doRebuild(r *k8sruns.Run, step string) error {
	s, err := changing(r)
	if err != nil {
		return err
	}
	var p etcdPlan
	if err := r.Plan(&p); err != nil {
		return err
	}
	switch step {
	case "look":
		if slices.ContainsFunc(s.machines, func(m *machine) bool { return m.Run == r.ID }) {
			return nil // some were destroyed already
		}
		// Before the first one goes: one that is not touched would keep its address.
		for _, m := range s.machines {
			if _, err := s.find(m); err != nil {
				return fmt.Errorf("%s, the machine %d: %w. Nothing was destroyed", m.Name, m.VMID, err)
			}
		}
		return s.tryOut(p)
	case "destroy":
		return s.replace()
	case "image":
		return s.images(s.machines)
	case "machines":
		if err := s.make(s.machines); err != nil {
			return err
		}
		for _, m := range s.machines { // one may have another number
			if _, err := r.DB.Exec(r.Through(), `UPDATE kubernetes_cluster_nodes SET vmid = $3 WHERE cluster_id = $1 AND node_name = $2`, s.cluster, m.Name, m.VMID); err != nil {
				return err
			}
		}
		return nil
	case "boot":
		return s.boot(s.machines)
	case "reset":
		return s.on(s.servers()[0], func(o *onMachine) error {
			if err := s.prepare(o); err != nil {
				return err
			}
			return s.reset(o, p)
		})
	case "first":
		first := s.servers()[0]
		if first.State == joined {
			return nil
		}
		err := s.on(first, func(o *onMachine) error {
			if _, err := o.do(start, o.unit(), o.service()); err != nil {
				return err
			}
			if err := s.newMachines(o); err != nil {
				return err
			}
			return s.up(o, o.Name)
		})
		if err != nil {
			return err
		}
		first.State = joined
		return s.save(first)
	case "join":
		return s.join(s.machines)
	case "nodes":
		return s.allReady()
	}
	return fmt.Errorf("no step %q", step)
}

// replace destroys the machines of the cluster, and plans new ones in their place.
func (s *site) replace() error {
	for _, m := range slices.Backward(s.machines) {
		if m.Run == s.ID {
			continue
		}
		if err := s.Check(); err != nil {
			return err
		}
		err := s.destroyOne(m)
		if errors.Is(err, errOther) {
			s.Warn("The machine %d is not touched, because it does not have the name and the identifier of %s.", m.VMID, m.Name)
		} else if err != nil {
			return fmt.Errorf("%s: %w", m.Name, err)
		}
		if _, err := s.DB.Exec(s.Through(), `UPDATE k8s_machines SET run_id = $2, uuid = $3, host_key = NULL, state = 'planned' WHERE id = $1`, m.ID, s.ID, ids.UUID()); err != nil {
			return err
		}
	}
	return nil
}

// newMachines makes the restored cluster forget what it knew about its old
// machines: the passwords of their nodes, which the new ones do not have, and the
// volumes that were attached to them.
func (s *site) newMachines(o *onMachine) error {
	var last error
	err := s.Until(15*time.Minute, s.net.Pause, "k3s on "+o.Name+" did not start", func() (bool, error) {
		args := []string{"-n", "kube-system", "delete", "secret", "--ignore-not-found"}
		for _, m := range s.machines {
			args = append(args, m.Name+".node-password.k3s")
		}
		if _, last = o.do(kubectl, "", args...); last != nil {
			return false, nil
		}
		_, last = o.do(kubectl, "", "delete", "volumeattachments", "--all", "--wait=false")
		return last == nil, nil
	})
	if err != nil && last != nil && s.Check() == nil {
		return fmt.Errorf("%w: %s", err, last)
	}
	return err
}

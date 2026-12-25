package updates

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// view is a cluster at one moment.
type view struct {
	nodes   []seen
	guests  []tenant.Row // that run
	quorate bool
	votes   int  // nodes, and the third vote of a small cluster
	extra   int  // the third vote
	ha      bool // high availability has guests
}

type seen struct {
	name        string
	online      bool
	maintenance bool
	uptime      int64
}

func (v *view) node(name string) *seen {
	if i := slices.IndexFunc(v.nodes, func(n seen) bool { return n.name == name }); i >= 0 {
		return &v.nodes[i]
	}
	return nil
}

// on lists the guests that run on a node.
func (v *view) on(node string) []tenant.Row {
	return slices.DeleteFunc(slices.Clone(v.guests), func(g tenant.Row) bool { return g["node"] != node })
}

// without tells whether the cluster keeps its majority when a node is off.
func (v *view) without(name string) bool {
	left := v.extra
	for _, n := range v.nodes {
		if n.online && n.name != name {
			left++
		}
	}
	return len(v.nodes) == 1 || left*2 > v.votes
}

func get[T any](ctx context.Context, r *runner, conn proxmox.Connection, path string) (T, error) {
	return proxmox.Get[T](ctx, r.Proxmox, conn, path)
}

func at(node, path string) string { return "/nodes/" + proxmox.Escape(node) + path }

func number(v any) float64 { n, _ := loose.Numeric(v); return n }

func managed(row tenant.Row) bool {
	state := loose.Text(row["hastate"])
	return row["hastate"] != nil && state != "" && state != "ignored" && state != "unmanaged"
}

// look reads the state of a cluster. Every answer is needed.
func (r *runner) look(ctx context.Context, conn proxmox.Connection) (*view, error) {
	rows, err := get[[]tenant.Row](ctx, r, conn, "/cluster/resources")
	if err != nil {
		return nil, err
	}
	status, err := get[[]tenant.Row](ctx, r, conn, "/cluster/status")
	if err != nil {
		return nil, err
	}
	resources, err := get[[]tenant.Row](ctx, r, conn, "/cluster/ha/resources")
	if err != nil {
		return nil, err
	}
	v := &view{ha: len(resources) > 0, quorate: true}
	online := map[string]bool{}
	for _, row := range status {
		switch row["type"] {
		case "cluster":
			v.quorate = number(row["quorate"]) == 1 || row["quorate"] == true
		case "node":
			online[loose.Text(row["name"])] = number(row["online"]) == 1 || row["online"] == true
		}
	}
	for _, row := range rows {
		switch row["type"] {
		case "node":
			name := loose.Text(row["node"])
			v.nodes = append(v.nodes, seen{name: name, online: row["status"] == "online" && online[name], maintenance: row["hastate"] == "maintenance", uptime: int64(number(row["uptime"]))})
		case "qemu", "lxc":
			if row["status"] == "running" {
				v.guests = append(v.guests, row)
			}
		}
	}
	slices.SortFunc(v.nodes, func(a, b seen) int { return strings.Compare(a.name, b.name) })
	v.votes = len(v.nodes)
	if len(v.nodes) > 1 {
		// A cluster without a third vote answers with nothing. The service on the
		// node answers too while it has no connection, and then has no vote.
		if third, err := get[tenant.Row](ctx, r, conn, "/cluster/config/qdevice"); err == nil && third["State"] == "Connected" {
			v.votes++
			v.extra = 1
		}
	}
	return v, nil
}

// pack is an update that waits.
type pack struct {
	Name string `json:"Package"`
	Old  string `json:"OldVersion"`
	New  string `json:"Version"`
}

func major(version string) string { v, _, _ := strings.Cut(version, "."); return v }

// leap returns the new version when the updates bring a new main version of Proxmox.
func leap(packs []pack) string {
	for _, p := range packs {
		if p.Name == "pve-manager" && p.Old != "" && major(p.Old) != major(p.New) {
			return p.New
		}
	}
	return ""
}

// overSSH sends a command to a node. With sure, it first checks that the machine
// which answers is that node. A command that ran and failed is an error too.
func (r *runner) overSSH(ctx context.Context, conn proxmox.Connection, node string, sure bool, command nodessh.Command) (string, error) {
	if node == theServer {
		return r.toServer(ctx, conn, command)
	}
	to := nodessh.Connection{ID: conn.ID, BaseURL: conn.BaseURL, BehindProxy: conn.BehindProxy}
	where, err := r.SSHNodes.Endpoint(ctx, to, node)
	if err != nil {
		return "", err
	}
	if sure {
		if err := r.SSH.VerifyTarget(ctx, to, node, where.Target); err != nil {
			return "", err
		}
	}
	result, err := r.SSH.Run(ctx, conn.ID, where.Target, command)
	if err == nil && !result.Success {
		err = errors.New(cmp.Or(result.Error, "the command failed"))
	}
	return result.Output, err
}

// progress is what a node says about its updates.
type progress struct {
	status  string
	log     string
	restart bool // the node needs one
}

func (r *runner) progress(ctx context.Context, conn proxmox.Connection, node string) (progress, error) {
	out, err := r.shell(ctx, conn, node, false, nodessh.Command{Op: nodessh.OpUpgradeStatus, Line: nodessh.UpgradeStatusCommand(), AsAccount: true})
	if err != nil {
		return progress{}, err
	}
	parts := strings.Split(out, "---SEPARATOR---")
	if len(parts) != 3 {
		return progress{}, errors.New("the node gave an answer that cannot be read")
	}
	return progress{strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2]) == "YES"}, nil
}

// disks is what a node has in Ceph.
type disks struct {
	host string // its name there
	osds []int
	down []int
}

type branch struct {
	ID       any      `json:"id"`
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Status   string   `json:"status"`
	Children []branch `json:"children"`
}

// inCeph finds the disks of a node. It asks a node that is online, and finds
// none when the cluster has no Ceph.
func (r *runner) inCeph(ctx context.Context, conn proxmox.Connection, v *view, node string) (disks, error) {
	ask := node
	if n := v.node(node); n == nil || !n.online {
		if i := slices.IndexFunc(v.nodes, func(n seen) bool { return n.online }); i >= 0 {
			ask = v.nodes[i].name
		}
	}
	tree, err := get[struct {
		Root branch `json:"root"`
	}](ctx, r, conn, at(ask, "/ceph/osd"))
	var refused *proxmox.StatusError
	if errors.As(err, &refused) && !proxmox.MaybeDone(err) && notThere(refused.Message) {
		return disks{}, nil
	}
	if err != nil {
		return disks{}, fmt.Errorf("cannot ask about Ceph: %w", err)
	}
	var out disks
	var walk func(b branch, host string)
	walk = func(b branch, host string) {
		if b.Type == "host" {
			host = b.Name
			if sameHost(host, node) {
				out.host = host
			}
		}
		if b.Type == "osd" && sameHost(host, node) {
			if id, ok := loose.Whole(b.ID); ok {
				out.osds = append(out.osds, id)
				if b.Status != "up" {
					out.down = append(out.down, id)
				}
			}
		}
		for _, c := range b.Children {
			walk(c, host)
		}
	}
	walk(tree.Root, "")
	slices.Sort(out.osds)
	return out, nil
}

// notThere tells whether Proxmox says that a node has no Ceph.
func notThere(message string) bool {
	return slices.ContainsFunc([]string{"not installed", "not initialized", "not fully configured", "binary not", "ceph.conf"}, func(part string) bool { return strings.Contains(message, part) })
}

func sameHost(host, node string) bool {
	short := func(s string) string { s, _, _ = strings.Cut(strings.ToLower(s), "."); return s }
	return host != "" && short(host) == short(node)
}

// whole tells whether all data in Ceph has all its copies. why says what is
// missing.
func (r *runner) whole(ctx context.Context, conn proxmox.Connection) (why string, err error) {
	status, err := get[tenant.Row](ctx, r, conn, "/cluster/ceph/status")
	if err != nil {
		return "", err
	}
	if health, _ := status["health"].(map[string]any); health["status"] == "HEALTH_ERR" {
		return "Ceph reports an error", nil
	}
	groups, _ := status["pgmap"].(map[string]any)
	states, _ := groups["pgs_by_state"].([]any)
	for _, state := range states {
		one, _ := state.(map[string]any)
		if name := loose.Text(one["state_name"]); !strings.HasPrefix(name, "active+clean") {
			return "Ceph has " + loose.Text(one["count"]) + " groups that are " + name, nil
		}
	}
	return "", nil
}

// mayStop asks Ceph whether the disks of a node may stop.
func (r *runner) mayStop(ctx context.Context, conn proxmox.Connection, node string, osds []int) error {
	if len(osds) == 0 {
		return nil
	}
	words := make([]string, len(osds))
	for i, id := range osds {
		words[i] = strconv.Itoa(id)
	}
	out, err := r.shell(ctx, conn, node, false, nodessh.Command{Op: nodessh.OpCephOKToStop, Line: nodessh.AsRoot("ceph osd ok-to-stop "+strings.Join(words, " ")+" -f json") + " 2>/dev/null; true"})
	if err != nil {
		return fmt.Errorf("Ceph could not be asked whether the disks of %s may stop: %w", node, err)
	}
	var said struct {
		OK *bool `json:"ok_to_stop"`
	}
	from, to := strings.Index(out, "{"), strings.LastIndex(out, "}")
	if from < 0 || to < from || json.Unmarshal([]byte(out[from:to+1]), &said) != nil || said.OK == nil {
		return fmt.Errorf("Ceph did not say whether the disks of %s may stop", node)
	}
	if !*said.OK {
		return fmt.Errorf("Ceph says that data would not be reachable without the disks of %s", node)
	}
	return nil
}

// setNoout keeps Ceph from copying the data of a host elsewhere, or no longer.
func (r *runner) setNoout(ctx context.Context, conn proxmox.Connection, node, host string, on bool) error {
	if _, err := nodessh.NodeName(host); err != nil {
		return fmt.Errorf("the name of %s in Ceph cannot be used", node)
	}
	verb := map[bool]string{true: "set-group", false: "unset-group"}[on]
	_, err := r.shell(ctx, conn, node, false, nodessh.Command{Op: nodessh.OpCephFlag, Line: nodessh.AsRoot("ceph osd " + verb + " noout " + host)})
	return err
}

func (r *runner) setMaintenance(ctx context.Context, conn proxmox.Connection, via, node string, on bool) error {
	command, err := nodessh.MaintenanceCommand(on, node)
	if err != nil {
		return err
	}
	_, err = r.shell(ctx, conn, via, false, nodessh.Command{Op: nodessh.OpMaintenance, Line: command})
	return err
}

// send asks Proxmox for a change that runs as a task, and waits for its end.
func (r *runner) send(ctx context.Context, conn proxmox.Connection, node, path string, form proxmox.Form, limit time.Duration) error {
	raw, err := r.Proxmox.PVE(ctx, conn, proxmox.Request{Method: "POST", Path: at(node, path), Body: form})
	if err != nil {
		return err
	}
	var task string
	if json.Unmarshal(raw, &task) != nil || task == "" {
		return errors.New("Proxmox started no task")
	}
	return r.Proxmox.WaitForTask(ctx, conn, node, task, proxmox.TaskWait{Timeout: limit, Interval: r.pace.task, AcceptWarnings: true})
}

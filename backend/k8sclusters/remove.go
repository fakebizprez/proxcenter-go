package k8sclusters

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8saccess"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// removals lets one request at a time remove a cluster, so that a guest is not
// destroyed twice.
type removals struct{ of sync.Map }

func remove(c *api.Call) error {
	id := c.Param("id")
	if err := k8s.Can(c, k8s.Manage, id); err != nil {
		return err
	}
	if _, err := k8s.Load(c, id); err != nil {
		return err
	}
	one, _ := api.Shared(c.Kit, func() *removals { return &removals{} }).of.LoadOrStore(id, &sync.Mutex{})
	mu := one.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()
	cl, err := k8s.Load(c, id)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	destroy := q.Get("destroyNodes") == "true" && cl.Source == "deployed"
	entry := audit.Entry{Action: "delete", ResourceType: "kubernetesCluster", ResourceID: cl.ID, ResourceName: cl.Name}
	details := map[string]any{"destroyedNodes": destroy}
	var vols []volume
	known := true
	if destroy {
		if err := c.CanGlobally(k8s.Provision); err != nil {
			return err
		}
		nodes, err := nodesOf(c, cl.ID)
		if err != nil {
			return err
		}
		d, err := newDestroyer(c, cl, nodes)
		if err != nil {
			return err
		}
		vols, known = volumesOf(c, cl) // while the cluster still runs
		if results, ok := d.destroy(c.Context(), nodes); !ok {
			const failed = "node destruction failed"
			entry.Status, entry.Details = audit.Failure, map[string]any{"error": failed, "results": results}
			if err := k8s.Record(c, entry); err != nil {
				return err
			}
			return c.JSON(http.StatusConflict, map[string]any{"error": failed, "results": results})
		}
		if q.Get("deleteVolumes") == "true" {
			details["deletedVolumes"] = true
		}
	} else if _, err := k8saccess.Closed(c.Context(), c.Kit, cl.ID, "cluster removed"); err != nil {
		return err
	}
	left := cleanUp(c, cl, destroy, q.Get("deleteVolumes") == "true", vols, known)
	bindings, err := k8saccess.Leave(c.Context(), c.Kit, cl, !destroy)
	if err != nil {
		return err
	}
	if bindings != nil {
		left.Items = append(left.Items, bindings.Items...)
		left.ClusterCommands = bindings.ClusterCommands
	}
	if err := c.Tx(func(tx pgx.Tx) error { return forget(c.Context(), tx, cl) }); err != nil {
		return err
	}
	cl.Forget()
	if cl.Run != nil {
		// Node asks the orchestrator to end the run, and says whether it did.
		details[map[bool]string{true: "runTornDown", false: "runDetached"}[destroy]] = false
	}
	entry.Details = details
	if err := k8s.Record(c, entry); err != nil {
		return err
	}
	answer := map[string]any{"ok": true}
	if len(left.Items) > 0 {
		answer["leftovers"] = left
	}
	return c.JSON(http.StatusOK, answer)
}

// forget deletes the rows of a cluster, with the roles that name it or one of
// its projects.
func forget(ctx context.Context, tx pgx.Tx, cl *k8s.Cluster) error {
	for _, table := range []string{"rbac_user_roles", "rbac_user_permissions"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE tenant_id = $1 AND (scope_type = 'k8s_cluster' AND scope_target = $2
			OR scope_type = 'k8s_project' AND scope_target IN (SELECT id FROM k8s_projects WHERE tenant_id = $1 AND cluster_id = $2))`, cl.Tenant, cl.ID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM kubernetes_cluster_nodes WHERE cluster_id = $1`, cl.ID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM kubernetes_clusters WHERE id = $1 AND tenant_id = $2`, cl.ID, cl.Tenant)
	return err
}

// node is a guest that ProxCenter deployed as a node of a cluster.
type node struct {
	Name, Connection string
	VMID             int
}

func nodesOf(c *api.Call, cluster string) ([]node, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT node_name, connection_id, vmid FROM kubernetes_cluster_nodes WHERE cluster_id = $1 ORDER BY "createdAt", node_name`, cluster)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[node])
}

// result is what became of the guest of a node.
type result struct {
	VMID    int    `json:"vmid"`
	Name    string `json:"nodeName"`
	Status  string `json:"status"`
	Error   string `json:"error,omitempty"`
	Warning string `json:"snippetWarning,omitempty"`
}

type destroyer struct {
	*api.Kit
	cluster string
	pve     map[string]proxmox.Connection
}

// newDestroyer checks the right to delete the guests on each connection.
func newDestroyer(c *api.Call, cl *k8s.Cluster, nodes []node) (*destroyer, error) {
	infra, err := c.Infra()
	if err != nil {
		return nil, err
	}
	d := &destroyer{c.Kit, cl.Name, map[string]proxmox.Connection{}}
	for _, n := range nodes {
		if _, seen := d.pve[n.Connection]; seen {
			continue
		}
		if infra.Kind == tenant.IaaS {
			return nil, api.Refuse(http.StatusForbidden, "tenant_vdc_unsupported")
		}
		if ids, all := infra.Connections(); !all && !ids.Has(n.Connection) {
			return nil, api.Refuse(http.StatusNotFound, "connection_not_found")
		}
		if err := c.Can("vm.delete", authz.Resource{Kind: authz.KindConnection, ID: n.Connection}); err != nil {
			return nil, err
		}
		if d.pve[n.Connection], err = c.PVE(n.Connection); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// found is a guest as it is now.
type found struct {
	node, status, snippet string
}

// check finds the guest of a node, and refuses one that is no longer the node:
// the id of a guest that is gone is given to another one. It is nil when no
// guest has the id.
func (d *destroyer) check(ctx context.Context, n node) (*found, error) {
	conn := d.pve[n.Connection]
	rows, err := proxmox.Get[[]map[string]any](ctx, d.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		return nil, err
	}
	if rows == nil {
		return nil, errors.New("the cluster returned no guest list")
	}
	var f *found
	for _, r := range rows {
		if on, _ := r["node"].(string); on != "" && r["type"] == "qemu" && r["vmid"] == float64(n.VMID) {
			status, _ := r["status"].(string)
			f = &found{node: on, status: status}
			break
		}
	}
	if f == nil {
		return nil, nil
	}
	config, err := proxmox.Get[map[string]any](ctx, d.Proxmox, conn, d.path(f.node, n)+"/config")
	if err != nil {
		return nil, err
	}
	text := func(key string) string { s, _ := config[key].(string); return s }
	tags := strings.FieldsFunc(strings.ToLower(text("tags")), func(r rune) bool { return strings.ContainsRune(";, \t\n", r) })
	if text("name") != n.Name || !slices.Contains(tags, "proxcenter") || !slices.Contains(tags, strings.ToLower(d.cluster)) {
		return nil, fmt.Errorf("vm %d is no longer node %s of cluster %s", n.VMID, n.Name, d.cluster)
	}
	for part := range strings.SplitSeq(text("cicustom"), ",") {
		if volume, ok := strings.CutPrefix(strings.TrimSpace(part), "user="); ok {
			f.snippet = strings.TrimSpace(volume)
			break
		}
	}
	return f, nil
}

func (d *destroyer) path(on string, n node) string {
	return "/nodes/" + proxmox.Escape(on) + "/qemu/" + strconv.Itoa(n.VMID)
}

func (d *destroyer) call(ctx context.Context, n node, method, path string) error {
	_, err := d.Proxmox.PVE(ctx, d.pve[n.Connection], proxmox.Request{Method: method, Path: path})
	return err
}

// destroy deletes the guests of all nodes, one after the other. It touches none
// when one of them is not what it should be.
func (d *destroyer) destroy(ctx context.Context, nodes []node) (results []result, ok bool) {
	ok = true
	for _, n := range nodes {
		r := result{VMID: n.VMID, Name: n.Name, Status: "kept"}
		if _, err := d.check(ctx, n); err != nil && !guests.IsGone(err) {
			r.Status, r.Error, ok = "error", err.Error(), false
		}
		results = append(results, r)
	}
	if !ok {
		return results, false
	}
	// Half a cluster is of no use to anyone, so a client that leaves does not
	// stop it.
	ctx = context.WithoutCancel(ctx)
	for i, n := range nodes {
		r := &results[i]
		done, warning, err := d.destroyOne(ctx, n)
		r.Status, r.Warning = "destroyed", warning
		switch {
		case guests.IsGone(err) || err == nil && !done:
			r.Status = "already-gone"
		case err != nil:
			r.Status, r.Error, ok = "error", err.Error(), false
		}
	}
	return results, ok
}

// The waits for a guest to stop.
var (
	stopLooks = 30
	stopPause = 2 * time.Second
)

func (d *destroyer) destroyOne(ctx context.Context, n node) (done bool, warning string, err error) {
	f, err := d.check(ctx, n)
	if err != nil || f == nil {
		return false, "", err
	}
	path := d.path(f.node, n)
	if f.status != "stopped" {
		if err := d.call(ctx, n, http.MethodPost, path+"/status/stop"); err != nil {
			return false, "", err
		}
		if err := d.waitStopped(ctx, n, path); err != nil {
			return false, "", err
		}
	}
	if err := d.call(ctx, n, http.MethodDelete, path+"?purge=1&destroy-unreferenced-disks=1"); err != nil {
		return false, "", err
	}
	if storage, _, ok := strings.Cut(f.snippet, ":"); ok && storage != "" {
		if err := d.call(ctx, n, http.MethodDelete, "/nodes/"+proxmox.Escape(f.node)+"/storage/"+proxmox.Escape(storage)+"/content/"+proxmox.Escape(f.snippet)); err != nil {
			warning = err.Error()
		}
	}
	if err := ipam.ReleaseGuest(ctx, d.DB, n.Connection, n.VMID); err != nil {
		d.Log.Error("cannot release the addresses of a deleted guest", "connection", n.Connection, "vmid", n.VMID, "error", err)
	}
	return true, warning, nil
}

func (d *destroyer) waitStopped(ctx context.Context, n node, path string) error {
	for range stopLooks {
		now, err := proxmox.Get[map[string]any](ctx, d.Proxmox, d.pve[n.Connection], path+"/status/current")
		if err != nil {
			return err
		}
		if lock, _ := now["lock"].(string); now["status"] == "stopped" && lock == "" {
			return nil
		}
		time.Sleep(stopPause)
	}
	return fmt.Errorf("vm %d did not stop in time", n.VMID)
}

// The CSI driver of a cluster makes disks in Proxmox with an identity of its
// own. Both stay when the guests go.
const (
	csiDriver = "csi.proxmox.sinextra.dev"
	csiRole   = "PxcCsi"
	csiUsers  = "pxc-csi-" // how the users begin that ProxCenter made
)

// What may stand in a command that an administrator runs as root, or in a path.
// Whoever may make a volume in the cluster chooses its name.
var (
	userForm    = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+$`)
	tokenForm   = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9_-]+$`)
	storageForm = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{0,99}$`)
	hostForm    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	volumeForm  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`)
	driverForm  = regexp.MustCompile(`^vm-9999-pvc-[A-Za-z0-9-]{1,64}$`)
)

type volume struct{ node, storage, name string }

// volumesOf reads which disks the driver made. known is false when the cluster
// does not say.
func volumesOf(c *api.Call, cl *k8s.Cluster) (vols []volume, known bool) {
	var has bool
	if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM k8s_infra_bricks WHERE tenant_id = $1 AND cluster_id = $2 AND brick = 'csi')`, cl.Tenant, cl.ID).Scan(&has); err != nil {
		return nil, false
	}
	if !has {
		return nil, true
	}
	client, err := cl.Client()
	if err != nil {
		return nil, false
	}
	list, err := client.All(c.Context(), "/api/v1/persistentvolumes", nil)
	if err != nil {
		return nil, false
	}
	for _, pv := range list.Items {
		parts := strings.Split(k8s.Text(pv, "spec", "csi", "volumeHandle"), "/") // region, node, storage and disk
		if k8s.Text(pv, "spec", "csi", "driver") != csiDriver || len(parts) < 4 {
			continue
		}
		if v := (volume{parts[1], parts[2], parts[3]}); hostForm.MatchString(v.node) && storageForm.MatchString(v.storage) && volumeForm.MatchString(v.name) {
			vols = append(vols, v)
		}
	}
	return vols, !list.More
}

// identity is who the driver is in Proxmox.
type identity struct {
	Connection, User, Token string
	Managed                 bool // ProxCenter made it
	Storages                []string
	VMIDs                   []int
}

func (id identity) paths() []string {
	var out []string
	for _, s := range id.Storages {
		out = append(out, "/storage/"+s)
	}
	for _, v := range id.VMIDs {
		out = append(out, "/vms/"+strconv.Itoa(v))
	}
	return out
}

// commands are what removes the identity by hand, or nothing when a word in them
// is not one of Proxmox. aclOnly leaves out the user.
func (id identity) commands(aclOnly bool) []string {
	if !userForm.MatchString(id.User) || !tokenForm.MatchString(id.Token) || !strings.HasPrefix(id.Token, id.User+"!") ||
		slices.ContainsFunc(id.Storages, func(s string) bool { return !storageForm.MatchString(s) }) || slices.ContainsFunc(id.VMIDs, func(v int) bool { return v <= 0 }) {
		return nil
	}
	var out []string
	for _, p := range id.paths() {
		out = append(out, "pveum acl delete "+p+" --roles "+csiRole+" --users "+id.User+" --tokens '"+id.Token+"'")
	}
	if !aclOnly {
		out = append(out, "pveum user delete "+id.User)
	}
	return out
}

// cleanUp removes what the CSI driver has in Proxmox once the guests are gone,
// and returns what is left, with the commands for it. It never keeps a cluster
// from being removed.
func cleanUp(c *api.Call, cl *k8s.Cluster, destroyed, deleteVolumes bool, vols []volume, known bool) *k8saccess.Leftovers {
	ctx := context.WithoutCancel(c.Context())
	left := &k8saccess.Leftovers{Items: []string{}, Commands: []string{}}
	var id identity
	err := c.DB.QueryRow(ctx, `SELECT connection_id, pve_user, token_id, managed, storages, vmids FROM k8s_csi_identities WHERE tenant_id = $1 AND cluster_id = $2`, cl.Tenant, cl.ID).
		Scan(&id.Connection, &id.User, &id.Token, &id.Managed, &id.Storages, &id.VMIDs)
	has := !errors.Is(err, pgx.ErrNoRows)
	if has && err != nil {
		c.Log.Error("cannot read the CSI identity of a cluster", "error", err)
		left.Items = append(left.Items, "cleanup_failed")
		return left
	}
	var conn *proxmox.Connection
	if has && destroyed {
		if found, err := c.PVE(id.Connection); err == nil {
			conn = &found
		}
	}
	switch {
	case !has:
	case destroyed && id.Managed && conn != nil:
		removeIdentity(ctx, c, *conn, id, left)
	default: // a cluster that goes on needs it, and one that ProxCenter did not make is not its to delete
		left.Items = append(left.Items, "user "+id.User)
		left.Commands = append(left.Commands, id.commands(false)...)
	}
	if !destroyed {
		return left
	}
	if !known {
		left.Items = append(left.Items, "volumes_unknown")
	}
	for _, v := range vols {
		full := v.storage + ":" + v.name
		// A volume of the cluster can name the disk of any guest. Only the ones the
		// driver made, on a storage it was given, are the cluster's.
		if !driverForm.MatchString(v.name) || !slices.Contains(id.Storages, v.storage) {
			left.Items = append(left.Items, "volume "+full)
			continue
		}
		if deleteVolumes && conn != nil {
			if _, err := c.Proxmox.PVE(ctx, *conn, proxmox.Request{Method: http.MethodDelete, Path: "/nodes/" + v.node + "/storage/" + v.storage + "/content/" + proxmox.Escape(full)}); err == nil {
				continue
			}
		}
		left.Items = append(left.Items, "volume "+full)
		left.Commands = append(left.Commands, "pvesm free "+full)
	}
	return left
}

// removeIdentity takes the rights of the driver away, then its user, and then the
// role when nobody else has it.
func removeIdentity(ctx context.Context, c *api.Call, conn proxmox.Connection, id identity, left *k8saccess.Leftovers) {
	if !strings.HasPrefix(id.User, csiUsers) || !userForm.MatchString(id.User) {
		left.Items = append(left.Items, "user "+id.User)
		left.Commands = append(left.Commands, id.commands(false)...)
		return
	}
	send := func(r proxmox.Request) error {
		_, err := c.Proxmox.PVE(ctx, conn, r)
		return err
	}
	revoked := true
	for _, path := range id.paths() {
		// Proxmox drops the rights of a user with the user, but not those of its token.
		if send(proxmox.Request{Method: http.MethodPut, Path: "/access/acl", Body: proxmox.Form{{"path", path}, {"roles", csiRole}, {"users", id.User}, {"tokens", id.Token}, {"delete", "1"}}}) != nil {
			left.Items = append(left.Items, "acl "+id.Token)
			revoked = false
			break
		}
	}
	if send(proxmox.Request{Method: http.MethodDelete, Path: "/access/users/" + proxmox.Escape(id.User)}) != nil {
		left.Items = append(left.Items, "user "+id.User)
		if revoked {
			left.Commands = append(left.Commands, "pveum user delete "+id.User)
		} else {
			left.Commands = append(left.Commands, id.commands(false)...)
		}
		return
	}
	if !revoked {
		left.Commands = append(left.Commands, id.commands(true)...)
	}
	acl, err := proxmox.Get[[]map[string]any](ctx, c.Proxmox, conn, "/access/acl")
	if err == nil && acl != nil && !slices.ContainsFunc(acl, func(a map[string]any) bool { return a["roleid"] == csiRole }) {
		_ = send(proxmox.Request{Method: http.MethodDelete, Path: "/access/roles/" + csiRole}) // one that stays does no harm
	}
}

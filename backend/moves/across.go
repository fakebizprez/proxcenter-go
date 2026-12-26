package moves

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
)

// crossing is a copy to another cluster that the provider or an MSP asks for.
type crossing struct {
	conn, kind, node, vmid string
	target                 string
	landing                landing
	storage, bridge        string
	online, remove         any // as they were sent
	limit                  string
	number                 string // for the copy, "" for the same
	restore                *restore
}

// mapForm is the name of a storage or a bridge, or a mapping of them.
var mapForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:,-]*$`)

// crossingOf reads a request and checks the rights on both clusters.
func crossingOf(c *api.Call) (*crossing, error) {
	bad := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	x := &crossing{conn: c.Param("id"), kind: c.Param("type")}
	if x.kind != "qemu" && x.kind != "lxc" {
		return nil, bad("Unsupported guest type")
	}
	var err1, err2 error
	x.vmid, err1 = nodessh.VMID(c.Param("vmid"))
	x.node, err2 = nodessh.NodeName(c.Param("node"))
	if err1 != nil || err2 != nil {
		return nil, bad("Invalid node name or vmid")
	}
	guest := authz.VM(x.conn, x.node, x.kind, x.vmid)
	if err := c.Can("vm.migrate", guest); err != nil {
		return nil, err
	}
	infra, err := c.Infra()
	if err != nil {
		return nil, err
	}
	if err := infra.CheckMigration(x.conn); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(c.R.Body)
	if err != nil {
		return nil, err
	}
	var in loose.Object
	if json.Unmarshal(data, &in) != nil || in == nil {
		return nil, bad("Invalid JSON body")
	}
	if !loose.Truthy(in["targetConnectionId"]) {
		return nil, bad("targetConnectionId is required")
	}
	if x.target = in.String("targetConnectionId"); x.target == "" {
		return nil, bad("targetConnectionId must be a string")
	}
	if err := c.Can("vm.migrate", authz.Connection(x.target)); err != nil {
		return nil, err
	}
	if infra.CheckMigration(x.target) != nil {
		return nil, api.Refuse(http.StatusForbidden, "Cross-cluster migration target must be a connection owned by your tenant")
	}
	if x.remove = in["delete"]; !in.Has("delete") {
		x.remove = false
	}
	if loose.Truthy(x.remove) {
		if err := c.Can("vm.delete", guest); err != nil {
			return nil, err
		}
	}
	if !loose.Truthy(in["targetNode"]) {
		return nil, bad("targetNode is required")
	}
	if x.landing.node, err = nodessh.NodeName(in.String("targetNode")); err != nil {
		return nil, bad("Invalid targetNode")
	}
	for _, f := range []struct {
		name string
		to   *string
	}{{"targetStorage", &x.storage}, {"targetBridge", &x.bridge}} {
		if !loose.Truthy(in[f.name]) {
			return nil, bad(f.name + " is required")
		}
		if *f.to = in.String(f.name); !mapForm.MatchString(*f.to) {
			return nil, bad("Invalid " + f.name)
		}
	}
	if x.online = in["online"]; !in.Has("online") {
		x.online = true
	}
	x.landing.vmid = x.vmid
	if v := in["targetVmid"]; v != nil && v != "" {
		if x.number, err = nodessh.VMID(pveform.Text(v)); err != nil {
			return nil, bad("Invalid targetVmid")
		}
		x.landing.vmid = x.number
	}
	if v := in["bwlimit"]; v != nil && v != "" {
		if n, ok := loose.Numeric(v); !ok || n < 0 {
			return nil, bad("Invalid bwlimit")
		}
		x.limit = pveform.Text(v)
	}
	if x.restore = restoreOf(in["restore"]); x.restore != nil && x.restore.changes() {
		if !x.restore.of(x.kind, x.vmid) {
			return nil, bad("What to restore is not of this guest")
		}
		for _, conn := range []string{x.conn, x.target} {
			if err := c.Can("node.manage", authz.Connection(conn)); err != nil {
				return nil, err
			}
		}
	}
	return x, nil
}

// across answers POST remote-migrate.
func (mv *mover) across(c *api.Call) error {
	x, err := crossingOf(c)
	if err != nil {
		return err
	}
	from, err := c.PVE(x.conn)
	if err != nil {
		return err
	}
	if card, err := publicCard(c, from, x.kind, x.node, x.vmid); err != nil {
		return err
	} else if card != nil {
		return held.Refuse("The guest has %s, which belongs to this cluster. Take it off first. The virtual datacenter keeps it.", card.Called(c.Caller.Tenant))
	}
	to, err := c.PVE(x.target)
	if err != nil {
		return err
	}
	if x.restore != nil {
		jobs, err := guests.Replications(c.Context(), c.Proxmox, from, x.vmid)
		if err != nil {
			return err
		}
		if len(jobs) > 0 {
			var names []string
			for _, j := range jobs {
				names = append(names, j.ID)
			}
			return api.Refuse(http.StatusConflict, "Proxmox is still removing replication job(s) "+strings.Join(names, ", ")+
				" for this VM. Cross-cluster migration stays blocked until that finishes, usually about a minute.")
		}
	}
	nodes, err := list(c, to, "/nodes")
	if err != nil {
		return api.Refuse(http.StatusBadRequest, "Could not list the nodes of the target cluster: "+err.Error())
	}
	if !slices.ContainsFunc(nodes, func(n object) bool { return n["node"] == x.landing.node }) {
		return api.Refuse(http.StatusBadRequest, `targetNode "`+x.landing.node+`" is not a node of the target cluster`)
	}
	if old := mv.tunnels.TooOld(c.Context(), c.Proxmox, x.kind, from, x.node, to, x.landing.node); old != nil {
		return &api.Refusal{Status: http.StatusConflict, Body: object{"error": old.String(), "code": "TARGET_TUNNEL_TOO_OLD", "context": old}}
	}
	end, err := endpointOf(c, to, x.landing.node)
	if err != nil {
		return api.Refuse(http.StatusBadRequest, err.Error())
	}
	all, err := list(c, from, "/cluster/resources?type=vm")
	if err != nil {
		return err
	}
	entry := find(all, x.vmid)
	pool := loose.Text(entry["pool"])
	if x.kind == "lxc" && pool != "" {
		home, err := byPool(c.Context(), c.DB, x.conn, pool)
		if err != nil {
			return err
		}
		if home != nil {
			return coded(http.StatusConflict, "CONTAINER_IN_VDC", "A container of a vDC cannot move to another cluster yet: only virtual machines join the vDC on the target")
		}
	}
	remove := loose.Truthy(x.remove)
	ssh, err := guests.HasSSH(c, x.conn)
	if err != nil {
		return err
	}
	var deletedBy *string
	if by := "ssh"; remove {
		if !ssh {
			by = "task"
		}
		deletedBy = &by
	}
	form := proxmox.Form{{"target-endpoint", end.text}, {"target-storage", x.storage}, {"target-bridge", x.bridge}}
	if x.number != "" {
		form.Add("target-vmid", x.number)
	}
	if loose.Truthy(x.online) {
		form.Add(map[string]string{"qemu": "online", "lxc": "restart"}[x.kind], "1")
	}
	if remove && !ssh {
		form.Add("delete", "1")
	}
	if x.limit != "" {
		form.Add("bwlimit", x.limit)
	}

	var hold quota.Hold // what the machine will use of the datacenter it joins
	defer func() { hold.Release() }()
	link, err := mv.linkOf(c, x, entry, to, &hold)
	if err != nil {
		return err
	}
	// From here on the work goes on when the caller leaves.
	own := later(c)
	c.R = c.R.WithContext(context.WithoutCancel(c.Context()))
	since := time.Now().Add(-30 * time.Second)
	data, err := c.Proxmox.PVE(c.Context(), from, proxmox.Request{Method: http.MethodPost, Path: at(x.node, x.kind, x.vmid) + "/remote_migrate", Body: form})
	if proxmox.MaybeDone(err) && x.kind == "qemu" {
		if task, state := findCopy(c, from, x.node, x.vmid, x.landing, since, 3, 2*time.Second); state == started {
			data, err = json.RawMessage(`"`+task+`"`), nil
		}
	}
	if err != nil {
		hold.Settle(c.Kit, from, x.node, "", err)
		return explained(err)
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "migrate", Category: "vms", ResourceType: x.kind, ResourceID: x.vmid, Details: object{
		"sourceNode": x.node, "targetNode": x.landing.node, "targetCluster": to.Name, "connectionId": x.conn, "online": x.online, "restore": x.restore != nil, "deleteSource": remove, "deletedBy": deletedBy,
	}}); err != nil {
		c.Log.Error("cannot record a copy to another cluster", "connection", x.conn, "vmid", x.vmid, "error", err)
	}
	var linked any
	if task := taskOf(data); task != "" {
		j := &journey{kind: x.kind, task: task, node: x.node, vmid: x.vmid, landing: x.landing, remove: remove, byTask: remove && !ssh, pool: pool, restore: x.restore, every: 2 * time.Second, mine: always}
		move := link.store(c, task)
		if move != "" {
			linked = object{"moveId": move, "name": link.target.name}
			j.mine = mv.pulse(own, move)
		}
		j.from, j.to = from, to
		kept := hold
		hold = quota.Hold{}
		go mv.guarded(own, move, func() {
			defer kept.Release()
			mv.accompany(own, j, move)
		})
	}
	noun := map[string]string{"qemu": "VM", "lxc": "container"}[x.kind]
	return c.JSON(http.StatusOK, object{
		"success": true, "data": data, "message": "Cross-cluster migration of " + noun + " " + c.Param("vmid") + " to " + x.landing.node + "@" + end.host + " started",
		"details": object{"sourceCluster": from.Name, "targetCluster": to.Name, "targetNode": x.landing.node, "targetStorage": x.storage, "targetBridge": x.bridge,
			"online": x.online, "deleteSource": x.remove, "deletedBy": deletedBy, "targetVdc": linked},
	})
}

// explained words the usual reasons why Proxmox refuses a copy.
func explained(err error) error {
	message := err.Error()
	var s *proxmox.StatusError
	switch {
	case strings.Contains(message, "no export formats"):
		message = "Cloud-init drives cannot be migrated. Please remove or reconfigure the cloud-init drive before migration."
	case strings.Contains(message, "permission denied"), errors.As(err, &s) && s.Status == http.StatusUnauthorized:
		message = "Permission denied on target cluster. Please verify the API token has sufficient permissions (Sys.Incoming on /, VM.Migrate, Datastore.AllocateSpace, etc.)"
	case strings.Contains(message, "storage") && strings.Contains(message, "not found"):
		message = `Target storage not found or not accessible. Verify the storage "` + message + `" exists and the API token has access.`
	default:
		return err
	}
	return api.Refuse(http.StatusInternalServerError, message)
}

// link is a copy that takes a machine of a tenant to a cluster where the tenant
// has a virtual datacenter too. The machine joins it at the end.
type link struct {
	*crossing
	mv           *mover
	name         string
	home, target *datacenter
	mapping
}

// linkOf returns the link of a copy, or nil when there is nothing to join. It
// looks before the copy starts, because the machine can be gone soon after. The
// machine must fit in the limits of the datacenter, which hold keeps for it.
func (mv *mover) linkOf(c *api.Call, x *crossing, entry object, to proxmox.Connection, hold *quota.Hold) (*link, error) {
	pool := loose.Text(entry["pool"])
	if x.kind == "lxc" || pool == "" {
		return nil, nil
	}
	home, err := byPool(c.Context(), c.DB, x.conn, pool)
	if err != nil || home == nil {
		return nil, err
	}
	all, err := ofTenant(c.Context(), c.DB, home.tenant)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(all, func(d *datacenter) bool { return d.conn == x.target })
	if i < 0 {
		return nil, nil
	}
	conn, err := open(c, x.conn, c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	config, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, at(x.node, "qemu", x.vmid)+"/config")
	if err != nil {
		return nil, err
	}
	l := &link{crossing: x, mv: mv, name: loose.Text(entry["name"]), home: home, target: all[i], mapping: mapping{map[string]string{}, map[string]string{}}}
	s := inspect(config)
	for _, g := range s.storages {
		l.Storages[g.Storage] = x.storage
	}
	for _, g := range s.bridges {
		l.Bridges[g.Bridge] = x.bridge
	}
	limits, err := quota.Of(c.Context(), c.DB, l.target.tenant, x.target, x.landing.node)
	if errors.Is(err, quota.ErrNode) {
		return nil, coded(http.StatusConflict, "NODE_NOT_IN_VDC", "The node "+x.landing.node+" is not part of the vDC "+l.target.name+", which the VM would join")
	}
	if err != nil || limits == nil {
		return l, err
	}
	uses, err := s.uses(c, conn, x.node, func(storage string) string { return mapped(x.storage, storage) })
	if err != nil {
		return nil, err
	}
	return l, limits.Reserve(c, to, x.landing.node, x.landing.vmid, uses, hold)
}

// mapped returns where Proxmox puts something from a storage: the form is one
// name for all, or pairs such as "a:b" with commas between them.
func mapped(form, from string) string {
	all := from
	for _, part := range strings.Split(form, ",") {
		a, b, pair := strings.Cut(part, ":")
		switch {
		case !pair:
			all = a
		case a == from:
			return b
		}
	}
	return all
}

// store writes the row of a copy that has started, and returns its id.
func (l *link) store(c *api.Call, task string) string {
	if l == nil {
		return ""
	}
	id := ids.Nano(21)
	_, err := c.DB.Exec(c.Context(), insertMove, id, l.home.tenant, l.name, l.vmid, l.landing.vmid, l.conn, l.node, l.home.id, l.crossing.target, l.landing.node, l.target.id,
		l.Storages, l.Bridges, loose.Truthy(l.online), loose.Truthy(l.remove), "provider", "copying", task, "", l.mv.holder, now())
	if err != nil {
		c.Log.Error("cannot store the move of a copy that runs", "connection", l.conn, "vmid", l.vmid, "task", task, "error", err)
		return ""
	}
	return id
}

// accompany follows a copy and ends the move it belongs to, if there is one.
func (mv *mover) accompany(c *api.Call, j *journey, move string) {
	if move != "" {
		if !mv.begin(move) {
			return
		}
		defer mv.end(move)
	}
	c, cancel := background(c)
	defer cancel()
	end, _, left, err := j.watch(c)
	switch {
	case err != nil:
		c.Log.Error("cannot follow a copy to another cluster", "connection", j.from.ID, "vmid", j.vmid, "task", j.task, "error", err)
	case move == "":
		if end == copied {
			if err := guests.MoveWall(c.Context(), c.DB, j.from.ID, j.vmid, j.to.ID, j.landing.vmid, "", !j.remove || left); err != nil {
				c.Log.Error("cannot take the wall of a guest along", "connection", j.from.ID, "vmid", j.vmid, "error", err)
				return
			}
			wallArrives(c, j.to, j.kind, j.landing)
		}
	case end == copied:
		var r *row
		if r, err = mv.read(c, move); err == nil {
			err = mv.finish(c, r, j.remove && left)
		}
		if err != nil {
			c.Log.Error("cannot end a move", "move", move, "error", err)
		}
	case end == unclear:
		mv.fail(c, move, unclearEnd)
	default:
		mv.fail(c, move, "The cross-cluster migration did not complete; the VM stays in its source vDC")
	}
}

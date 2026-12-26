package guests

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// This file moves a guest that is off to another cluster without copying its
// disks. They must be on a storage both clusters have, and only the
// configuration file moves.
//
// The order keeps the disks safe. Nothing stops two clusters from running a
// guest from the same disk, so the file leaves the source before it exists on
// the target. After a failure it goes back.

// passage is a move without a copy that is asked for.
type passage struct {
	guest
	c        *api.Call
	ctx      context.Context
	in       loose.Object
	from, to proxmox.Connection
	toNode   string
	fromSSH  bool
	toSSH    bool
}

// passageOf reads the request and checks the rights on both clusters.
func passageOf(c *api.Call) (*passage, error) {
	bad := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	p := &passage{guest: fromPath(c), c: c, ctx: c.Context()}
	if p.kind != "qemu" && p.kind != "lxc" {
		return nil, bad("Unknown guest type")
	}
	if !validNames(p.guest) {
		return nil, bad("Invalid node name or vmid")
	}
	if err := c.Can("vm.migrate", p.resource()); err != nil {
		return nil, err
	}
	var err error
	if p.in, _, err = objectOf(c); err != nil {
		return nil, err
	}
	target := p.in.String("targetConnectionId")
	switch {
	case p.in == nil:
		return nil, bad("Invalid JSON body")
	case target == "":
		return nil, bad("targetConnectionId is required")
	}
	if p.toNode, err = nodessh.NodeName(p.in.String("targetNode")); err != nil {
		return nil, bad("Invalid targetNode")
	}
	if err := c.Can("vm.migrate", authz.Connection(target)); err != nil {
		return nil, err
	}
	if err := mayLeave(c, p.conn, target); err != nil {
		return nil, err
	}
	if p.from, err = c.PVE(p.conn); err != nil {
		return nil, err
	}
	if p.to, err = c.PVE(target); err != nil {
		return nil, err
	}
	if _, err := p.open(c, false); err != nil {
		return nil, err
	}
	nodes, _ := proxmox.Get[[]object](p.ctx, c.Proxmox, p.to, "/nodes")
	if find(nodes, "node", p.toNode) == nil {
		return nil, bad(`targetNode "` + p.toNode + `" is not a node of the target cluster`)
	}
	return p, nil
}

func (p *passage) checkSSH() (err error) {
	if p.fromSSH, err = hasSSH(p.c, p.conn); err == nil {
		p.toSSH, err = hasSSH(p.c, p.to.ID)
	}
	return err
}

// shell runs commands on one node. A command that could not be tried counts as
// failed, so that a move that has begun is still undone.
type shell func(line, input string) nodessh.Result

func (p *passage) shell(conn proxmox.Connection, node string) (shell, error) {
	at, err := p.c.SSHNodes.Endpoint(p.ctx, nodessh.Connection{ID: conn.ID, BaseURL: conn.BaseURL, BehindProxy: conn.BehindProxy}, node)
	if err != nil {
		return nil, err
	}
	return func(line, input string) nodessh.Result {
		result, err := p.c.SSH.Run(p.ctx, conn.ID, at.Target, nodessh.Command{Op: nodessh.OpMigrateCommon, Line: line, Stdin: input})
		if err != nil {
			p.c.Log.Error("cannot run a command for a move to another cluster", "connection", conn.ID, "node", node, "error", err)
			return nodessh.Result{Error: "the command could not be run"}
		}
		return result
	}, nil
}

func (g guest) confFile(node string) string {
	folder := "qemu-server"
	if g.kind == "lxc" {
		folder = "lxc"
	}
	return "/etc/pve/nodes/" + node + "/" + folder + "/" + g.vmid + ".conf"
}

// proof tells whether a storage of the source is also one of the target.
type proof struct {
	Storage string   `json:"storage"`
	OK      bool     `json:"ok"`
	Target  string   `json:"target,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Detail  string   `json:"detail,omitempty"`
	Missing []string `json:"missing,omitempty"`
}

// prove finds the storages of the target that hold the disks of a guest. A name
// proves nothing, because two clusters can use the same name for different
// storages. So a small volume is made on the source, and looked for on the
// target.
func (p *passage) prove(disks inspected) ([]proof, error) {
	proofs := []proof{}
	if len(disks.storages) == 0 {
		return proofs, nil
	}
	sources, err := proxmox.Get[[]object](p.ctx, p.c.Proxmox, p.from, "/storage")
	if err != nil {
		return nil, err
	}
	targets, err := proxmox.Get[[]object](p.ctx, p.c.Proxmox, p.to, "/nodes/"+proxmox.Escape(p.toNode)+"/storage")
	if err != nil {
		return nil, err
	}
	for _, storage := range disks.storages { // one probe at a time
		kind := loose.Text(find(sources, "storage", storage)["type"])
		if kind == "zfspool" || kind == "lvmthin" || kind == "btrfs" {
			proofs = append(proofs, proof{Storage: storage, Reason: "local-type"})
			continue
		}
		candidates := p.candidates(storage, kind, targets)
		if len(candidates) == 0 {
			proofs = append(proofs, proof{Storage: storage, Reason: "no-candidate"})
			continue
		}
		proofs = append(proofs, p.probe(storage, candidates, disks.volumes[storage]))
	}
	return proofs, nil
}

// candidates returns the storages of the target that could be the same one, the
// one with the same name first.
func (p *passage) candidates(storage, kind string, targets []object) (names []string) {
	content := "images"
	if p.kind == "lxc" {
		content = "rootdir"
	}
	for _, t := range targets {
		if kind == "" || t["type"] != kind || t["active"] != 1.0 || t["enabled"] == 0.0 || !slices.Contains(strings.Split(loose.Text(t["content"]), ","), content) {
			continue
		}
		if name := loose.Text(t["storage"]); name == storage {
			names = append([]string{name}, names...)
		} else {
			names = append(names, name)
		}
	}
	return names
}

func nameInStorage(id string) string { return id[strings.Index(id, ":")+1:] }

func (p *passage) probe(storage string, candidates, wanted []string) proof {
	random := make([]byte, 4)
	_, _ = rand.Read(random)
	name := "vm-" + p.vmid + "-pxcprobe-" + hex.EncodeToString(random)
	path := p.nodePath("/storage/" + proxmox.Escape(storage) + "/content")
	data, err := change(p.c, p.from, http.MethodPost, path, proxmox.Form{{"vmid", p.vmid}, {"filename", name}, {"size", "4M"}})
	if err != nil {
		return proof{Storage: storage, Reason: "probe-failed", Detail: err.Error()}
	}
	var id string
	if json.Unmarshal(data, &id) != nil || id == "" {
		return proof{Storage: storage, Reason: "probe-failed", Detail: "Proxmox did not name the new volume"}
	}
	defer func() {
		if _, err := change(p.c, p.from, http.MethodDelete, path+"/"+proxmox.Escape(id), nil); err != nil {
			p.c.Log.Warn("cannot remove a probe volume", "connection", p.conn, "volume", id, "error", err)
		}
	}()
	for _, candidate := range candidates {
		rows, _ := proxmox.Get[[]object](p.ctx, p.c.Proxmox, p.to,
			"/nodes/"+proxmox.Escape(p.toNode)+"/storage/"+proxmox.Escape(candidate)+"/content?vmid="+proxmox.Escape(p.vmid))
		there, seen := map[string]bool{}, false
		for _, r := range rows {
			volume := nameInStorage(loose.Text(r["volid"]))
			there[volume] = true
			file := volume[strings.LastIndex(volume, "/")+1:]
			seen = seen || file == name || strings.HasPrefix(file, name+".")
		}
		if !seen {
			continue
		}
		// Two storages can share a pool and still show different volumes.
		var missing []string
		for _, volume := range wanted {
			if !there[nameInStorage(volume)] {
				missing = append(missing, volume)
			}
		}
		if len(missing) > 0 {
			return proof{Storage: storage, Reason: "volumes-missing", Missing: missing}
		}
		return proof{Storage: storage, OK: true, Target: candidate}
	}
	return proof{Storage: storage, Reason: "not-visible"}
}

func (g guest) nodePath(rest string) string { return "/nodes/" + proxmox.Escape(g.node) + rest }

func unproven(proofs []proof) (names []string) {
	for _, p := range proofs {
		if !p.OK {
			names = append(names, p.Storage)
		}
	}
	return names
}

// sharedStorage answers POST remote-migrate/shared-storage: whether a guest can
// move without a copy.
func sharedStorage(c *api.Call) error {
	p, err := passageOf(c)
	if err != nil {
		return err
	}
	if err := p.checkSSH(); err != nil {
		return err
	}
	lines, err := p.configuration()
	if err != nil {
		return err
	}
	disks := inspectLines(lines, p.kind)
	proofs, err := p.prove(disks)
	if err != nil {
		return err
	}
	relevant := slices.ContainsFunc(proofs, func(p proof) bool { return p.OK || p.Reason != "local-type" && p.Reason != "no-candidate" })
	no, err := p.leaves(p.ctx, c.DB)
	if err != nil {
		return err
	}
	reasons := []string{}
	for _, r := range []struct {
		is   bool
		name string
	}{{!p.fromSSH, "SSH_SOURCE"}, {!p.toSSH, "SSH_TARGET"}, {len(disks.tied) > 0, "NOT_PORTABLE"}, {len(unproven(proofs)) > 0, "STORAGE_NOT_SHARED"}, {no != nil, "PUBLIC_ADDRESS"}} {
		if r.is {
			reasons = append(reasons, r.name)
		}
	}
	return c.JSON(http.StatusOK, struct {
		Eligible bool     `json:"eligible"` // it can move now
		Relevant bool     `json:"relevant"` // another cluster could have its storage
		Reasons  []string `json:"reasons"`
		Storages []proof  `json:"storages"`
		Tied     []string `json:"blockers"`
		Images   []string `json:"isos"`
	}{relevant && len(reasons) == 0, relevant, reasons, proofs, append([]string{}, disks.tied...), append([]string{}, disks.images...)})
}

// configuration reads the file of the guest, or asks the API when SSH is off or
// fails. The API does not tell of snapshots, which is enough for a first look.
func (p *passage) configuration() ([]confLine, error) {
	if p.fromSSH {
		run, err := p.shell(p.from, p.node)
		if err != nil {
			return nil, err
		}
		if read := run("cat "+nodessh.Quote(p.confFile(p.node)), ""); read.Success && read.Output != "" {
			return confLines(read.Output), nil
		}
	}
	config, err := proxmox.Get[object](p.ctx, p.c.Proxmox, p.from, p.path("/config"))
	return optionLines(config), err
}

// moved is the outcome of a move.
type moved struct {
	OK         bool              `json:"ok"`
	Storages   map[string]string `json:"storages"` // of the source, with those of the target
	Taken      []string          `json:"detachedIsos"`
	Firewall   bool              `json:"firewall"`
	Archive    string            `json:"archive"` // the files of the source, without their endings
	Pool       string            `json:"sourcePool,omitempty"`
	Start      *string           `json:"startUpid"`
	StartError string            `json:"startError,omitempty"`
}

// failed is a move that did not happen.
type failed struct {
	Message string         `json:"error"`
	Code    string         `json:"code"`
	Context map[string]any `json:"context,omitempty"`
	Manual  []string       `json:"manual,omitempty"` // commands that finish a rollback
	Proofs  []proof        `json:"storages,omitempty"`
}

// refusal gives a failure its status. The caller can do something about most.
func (f failed) refusal() error {
	status := http.StatusConflict
	switch f.Code {
	case "CONF_UNREADABLE", "DETACH_FAILED", "TARGET_NOT_VISIBLE", "ROLLBACK_FAILED":
		status = http.StatusInternalServerError
	}
	return &api.Refusal{Status: status, Body: f}
}

// handover answers POST remote-migrate/handover.
func (i *inventory) handover(c *api.Call) error {
	p, err := passageOf(c)
	if err != nil {
		return err
	}
	bridge, err := nodessh.BridgeName(p.in.String("targetBridge"))
	if err != nil {
		return api.Refuse(http.StatusBadRequest, "Invalid targetBridge")
	}
	if err := p.checkSSH(); err != nil {
		return err
	}
	if !p.fromSSH || !p.toSSH {
		return failed{Code: "SSH_REQUIRED", Message: "The move without copy writes the guest configuration over SSH: enable SSH on both connections",
			Context: map[string]any{"source": loose.Text(p.fromSSH), "target": loose.Text(p.toSSH)}}.refusal()
	}
	if no, err := p.leaves(p.ctx, c.DB); err != nil {
		return err
	} else if no != nil {
		return no.refusal()
	}
	source, err := p.shell(p.from, p.node)
	if err != nil {
		return err
	}
	target, err := p.shell(p.to, p.toNode)
	if err != nil {
		return err
	}
	done, err := p.move(source, target, bridge, p.in["start"] == true)
	if err != nil {
		return err
	}
	i.forget(p.guest)
	if err := MoveWall(p.ctx, c.DB, p.conn, p.vmid, p.to.ID, p.vmid, "", false); err != nil {
		c.Log.Error("cannot take the wall of a guest along", "connection", p.conn, "vmid", p.vmid, "error", err)
	}
	details := map[string]any{"mode": "shared-storage", "sourceNode": p.node, "targetNode": p.toNode, "targetCluster": p.to.Name, "connectionId": p.conn,
		"storages": done.Storages, "firewall": done.Firewall, "archive": done.Archive, "started": done.Start != nil}
	if done.StartError != "" {
		details["startError"] = done.StartError
	}
	if _, err := c.Audit.Record(p.ctx, audit.Entry{Action: "migrate", Category: "vms", ResourceType: p.kind, ResourceID: p.vmid, Details: details}); err != nil {
		c.Log.Error("cannot record a move to another cluster", "connection", p.conn, "vmid", p.vmid, "error", err)
	}
	return c.JSON(http.StatusOK, map[string]any{
		"success": true, "data": done.Start, "task": map[string]string{"connectionId": p.to.ID, "node": p.toNode}, "handover": done,
	})
}

// cargo is what moves.
type cargo struct {
	before   string // the file as it is
	after    string // the file as the target gets it
	rules    string // of the firewall, "" without any
	storages map[string]string
	taken    []string
	pool     string
}

const (
	archiveFolder = "/var/lib/proxcenter/handover"
	fileThere     = "PXC_FW_PRESENT"
	fileAbsent    = "PXC_FW_ABSENT"
)

func (g guest) rulesFile() string { return "/etc/pve/firewall/" + g.vmid + ".fw" }

// asFile ends a text with a line break, which SSH cuts off.
func asFile(s string) string {
	if strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

// load makes every check, and changes nothing but the probes.
func (p *passage) load(source shell, bridge string) (out cargo, err error) {
	list := func(conn proxmox.Connection, path string) ([]object, error) {
		return proxmox.Get[[]object](p.ctx, p.c.Proxmox, conn, path)
	}
	now, err := proxmox.Get[object](p.ctx, p.c.Proxmox, p.from, p.path("/status/current"))
	if err != nil {
		return out, err
	}
	if now["status"] != "stopped" {
		status := loose.Text(either(now["status"], "unknown"))
		return out, failed{Code: "GUEST_RUNNING", Message: "The guest must be stopped first (status: " + status + ")", Context: map[string]any{"status": status}}.refusal()
	}
	id := "vm:" + p.vmid
	if p.kind == "lxc" {
		id = "ct:" + p.vmid
	}
	managed, err := list(p.from, "/cluster/ha/resources")
	if err != nil {
		return out, err
	}
	if find(managed, "sid", id) != nil {
		return out, failed{Code: "HA_MANAGED", Message: "The guest is managed by High Availability on the source cluster: remove it from HA first"}.refusal()
	}
	jobs, err := replicationsOf(p.ctx, p.c.Proxmox, p.from, p.vmid)
	if err != nil {
		return out, err
	}
	if len(jobs) > 0 {
		var names []string
		for _, j := range jobs {
			names = append(names, j.ID)
		}
		return out, failed{Code: "REPLICATED", Message: "The guest has replication job(s) " + strings.Join(names, ", ") + ": remove them first"}.refusal()
	}
	others, err := list(p.to, "/cluster/resources?type=vm")
	if err != nil {
		return out, err
	}
	for _, o := range others {
		if sameID(o["vmid"], p.vmid) {
			return out, failed{Code: "VMID_TAKEN", Message: "VMID " + p.vmid + " already exists on the target cluster (" + loose.Text(either(o["name"], "unnamed")) + " on " + loose.Text(either(o["node"], "?")) + ")",
				Context: map[string]any{"vmid": p.vmid, "node": loose.Text(o["node"])}}.refusal()
		}
	}

	read := source("cat "+nodessh.Quote(p.confFile(p.node)), "")
	if !read.Success || read.Output == "" {
		return out, failed{Code: "CONF_UNREADABLE", Message: "Could not read the guest configuration over SSH: " + or(read.Error, "empty file")}.refusal()
	}
	out.before = asFile(read.Output)
	disks := inspectLines(confLines(out.before), p.kind)
	if len(disks.tied) > 0 {
		keys := strings.Join(disks.tied, ", ")
		return out, failed{Code: "NOT_PORTABLE", Message: "The guest is bound to its node or locked (" + keys + ")", Context: map[string]any{"keys": keys}}.refusal()
	}
	proofs, err := p.prove(disks)
	if err != nil {
		return out, err
	}
	if names := strings.Join(unproven(proofs), ", "); names != "" {
		return out, failed{Code: "STORAGE_NOT_SHARED", Message: "No storage of the target cluster is proven to hold the disks on " + names, Context: map[string]any{"storages": names}, Proofs: proofs}.refusal()
	}
	out.storages = map[string]string{}
	for _, proven := range proofs {
		out.storages[proven.Storage] = proven.Target
	}
	if out.after, out.taken, err = remap(out.before, p.kind, out.storages, bridge); err != nil {
		return out, failed{Code: "STORAGE_NOT_SHARED", Message: err.Error(), Proofs: proofs}.refusal()
	}

	file := nodessh.Quote(p.rulesFile())
	read = source("if [ -e "+file+" ]; then echo "+fileThere+"; cat "+file+"; else echo "+fileAbsent+"; fi", "")
	if !read.Success {
		return out, failed{Code: "CONF_UNREADABLE", Message: "Could not read the guest firewall rules over SSH: " + or(read.Error, "unknown error")}.refusal()
	}
	if rules, there := strings.CutPrefix(read.Output, fileThere); there {
		out.rules = asFile(strings.TrimPrefix(rules, "\n"))
	}
	resources, _ := list(p.from, "/cluster/resources?type=vm")
	for _, r := range resources {
		if sameID(r["vmid"], p.vmid) {
			out.pool = loose.Text(r["pool"])
			break
		}
	}
	return out, nil
}

func or(s, otherwise string) string {
	if s == "" {
		return otherwise
	}
	return s
}

// move takes the guest out of the source, then gives it to the target.
func (p *passage) move(source, target shell, bridge string, start bool) (*moved, error) {
	load, err := p.load(source, bridge)
	if err != nil {
		return nil, err
	}
	p.ctx = context.WithoutCancel(p.ctx) // a caller who leaves must not stop it halfway
	done := &moved{OK: true, Storages: load.storages, Taken: load.taken, Firewall: load.rules != "", Pool: load.pool,
		Archive: archiveFolder + "/" + p.vmid + "-" + time.Now().UTC().Format("20060102T150405Z")}
	there := "/nodes/" + proxmox.Escape(p.toNode) + "/" + p.kind + "/" + p.vmid
	files := carrying{passage: p, cargo: load, archive: done.Archive, source: source, target: target}
	err = files.carry(func() error {
		_, err := p.c.Proxmox.PVE(p.ctx, p.to, proxmox.Request{Path: there + "/config"})
		return err
	})
	if err != nil {
		return nil, err
	}

	// A new guest with this number would inherit the place in the pool.
	if load.pool != "" {
		if _, err := change(p.c, p.from, http.MethodPut, "/pools/"+proxmox.Escape(load.pool), proxmox.Form{{"vms", p.vmid}, {"delete", "1"}}); err != nil {
			p.c.Log.Warn("cannot take a moved guest out of its pool", "connection", p.conn, "vmid", p.vmid, "pool", load.pool, "error", err)
		}
	}
	if start {
		data, err := change(p.c, p.to, http.MethodPost, there+"/status/start", nil)
		if err != nil {
			done.StartError = err.Error()
		} else if json.Unmarshal(data, &done.Start) != nil {
			done.Start = nil
		}
	}
	return done, nil
}

// carrying is the part of a move that changes files.
type carrying struct {
	*passage
	cargo
	archive        string // the files of the source, without their endings
	source, target shell
}

func (m carrying) kept() (conf, rules string) {
	return nodessh.Quote(m.archive + ".conf"), nodessh.Quote(m.archive + ".fw")
}

// carry moves the files. shown asks the target for the guest.
//
// A command that failed may still have done its work, because its answer can be
// lost. So the guest only goes back to the source when the target is known not
// to have it.
func (m carrying) carry(shown func() error) error {
	quote := nodessh.Quote
	sourceConf, targetConf, rules := quote(m.confFile(m.node)), quote(m.confFile(m.toNode)), quote(m.rulesFile())
	keptConf, keptRules := m.kept()

	// The source stops knowing the guest.
	take := "mkdir -p " + quote(archiveFolder) + " && chmod 700 " + quote(archiveFolder) + " && mv " + sourceConf + " " + keptConf
	if m.rules != "" {
		take += " && { mv " + rules + " " + keptRules + " || { mv " + keptConf + " " + sourceConf + "; exit 1; }; }"
	}
	if r := m.source(take, ""); !r.Success {
		message := "Could not detach the guest from the source cluster: " + or(r.Error, "unknown error")
		if !m.source(m.mend(), "").Success {
			return m.stuck(message)
		}
		return failed{Code: "DETACH_FAILED", Message: message}.refusal()
	}
	// The file that was moved must be the one that was checked.
	if r := m.source("cat "+keptConf, ""); !r.Success || asFile(r.Output) != m.before {
		return m.undo("CONF_CHANGED", "The guest configuration changed during the move")
	}
	// The target learns of it. Proxmox refuses a number another node has, and
	// the test refuses one this node has.
	if r := m.target("[ ! -e "+targetConf+" ] && tee "+targetConf+" > /dev/null", asFile(m.after)); !r.Success {
		message := "The target cluster refused the guest configuration: " + or(r.Error, "the file already exists")
		switch m.look(targetConf) {
		case absent:
			return m.undo("TARGET_WRITE_FAILED", message)
		case ours:
			return m.undo("TARGET_WRITE_FAILED", message, targetConf)
		}
		return m.stuck(message, targetConf)
	}
	if m.rules != "" {
		if r := m.target("tee "+rules+" > /dev/null", m.rules); !r.Success {
			return m.undo("TARGET_WRITE_FAILED", "The target cluster refused the guest firewall rules: "+or(r.Error, "unknown error"), targetConf, rules)
		}
	}
	if err := shown(); err != nil {
		written := []string{targetConf}
		if m.rules != "" {
			written = append(written, rules)
		}
		return m.undo("TARGET_NOT_VISIBLE", "The target cluster does not show the guest: "+err.Error(), written...)
	}
	return nil
}

// What the target has after a write that failed.
type found int

const (
	unknown found = iota
	absent        // no file, or that of another guest
	ours          // what was sent, or its beginning
)

func (m carrying) look(conf string) found {
	r := m.target("if [ -e "+conf+" ]; then echo "+fileThere+"; cat "+conf+"; else echo "+fileAbsent+"; fi", "")
	text, there := strings.CutPrefix(r.Output, fileThere)
	switch {
	case !r.Success:
		return unknown
	case !there && strings.TrimSpace(r.Output) == fileAbsent:
		return absent
	case !there:
		return unknown
	case strings.HasPrefix(asFile(m.after), strings.TrimPrefix(text, "\n")): // SSH cuts off the last line break
		return ours
	}
	return absent
}

// restore is the command that gives the guest back to the source.
func (m carrying) restore() string {
	keptConf, keptRules := m.kept()
	line := "mv " + keptConf + " " + nodessh.Quote(m.confFile(m.node))
	if m.rules != "" {
		line += " && mv " + keptRules + " " + nodessh.Quote(m.rulesFile())
	}
	return line
}

// mend is restore for when it is not known how far a command came. It succeeds
// only when the source has the guest.
func (m carrying) mend() string {
	keptConf, keptRules := m.kept()
	conf := nodessh.Quote(m.confFile(m.node))
	line := "{ [ ! -e " + keptConf + " ] || mv " + keptConf + " " + conf + "; }"
	if m.rules != "" {
		line += " && { [ ! -e " + keptRules + " ] || mv " + keptRules + " " + nodessh.Quote(m.rulesFile()) + "; }"
	}
	return line + " && [ -e " + conf + " ]"
}

// undo takes the written files off the target and gives the guest back to the
// source.
func (m carrying) undo(code, message string, written ...string) error {
	if len(written) > 0 {
		remove := "rm -f " + strings.Join(written, " ")
		if !m.target(remove, "").Success && !m.target(remove, "").Success {
			return m.stuck(message, written...)
		}
	}
	if !m.source(m.restore(), "").Success && !m.source(m.mend(), "").Success {
		return m.stuck(message)
	}
	return failed{Code: code, Message: message}.refusal()
}

// stuck is a move that needs a person. With files the target may still have, the
// guest stays off the source: two clusters must not run it from one disk.
func (m carrying) stuck(message string, maybe ...string) error {
	manual := []string{m.restore()}
	message += ". The rollback did not complete: finish it by hand on " + m.node
	if len(maybe) > 0 {
		manual = []string{"on " + m.toNode + ": rm -f " + strings.Join(maybe, " "), "on " + m.node + ": " + m.restore()}
		message += ", but only after " + m.toNode + " of the target cluster has no file of the guest"
	}
	return failed{Code: "ROLLBACK_FAILED", Message: message, Manual: manual}.refusal()
}

package ceph

import (
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

var (
	daemonID    = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$`)
	serviceName = regexp.MustCompile(`^(mon|mds|osd|mgr)\.([a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)$`)
	digits      = regexp.MustCompile(`^\d+$`)
	blockDevice = regexp.MustCompile(`^/dev/[A-Za-z0-9][A-Za-z0-9/_-]*$`)
	deviceClass = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
)

// addDaemon makes a monitor or a manager, named after its node.
func addDaemon(r *request) error {
	o, err := r.body()
	if err != nil {
		return err
	}
	kind := o.String("kind")
	if kind != "mon" && kind != "mgr" {
		return bad("kind must be mon or mgr")
	}
	if !daemonID.MatchString(r.node) {
		return bad(fmt.Sprintf(`The node name "%s" cannot be used as a %s id (letters, digits and dashes only)`, r.node, kind))
	}
	form := proxmox.Form{}
	if kind == "mon" {
		if form, err = monitorForm(o); err != nil {
			return err
		}
	}
	if err := r.load(); err != nil {
		return err
	}
	upid, err := r.send("POST", at(r.node, "/ceph/"+kind+"/"+proxmox.Escape(r.node)), form)
	if err != nil {
		return err
	}
	return r.data(Row{"upid": upid, "node": r.node, "kind": kind})
}

func monitorForm(o loose.Object) (proxmox.Form, error) {
	raw := given(o["mon-address"], o["monAddress"])
	if blank(raw) {
		return proxmox.Form{}, nil
	}
	s, ok := raw.(string)
	if !ok {
		return nil, bad("Invalid monitor address")
	}
	var all []string
	for a := range strings.SplitSeq(s, ",") {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		if ip, err := netip.ParseAddr(a); err != nil || ip.Zone() != "" {
			return nil, bad("Monitor address must be one or more IP addresses, comma separated")
		}
		all = append(all, a)
	}
	if len(all) == 0 {
		return proxmox.Form{}, nil
	}
	return proxmox.Form{{"mon-address", strings.Join(all, ",")}}, nil
}

// service starts, stops or restarts one daemon of the node. Ceph must agree
// before an OSD stops, unless the caller insists.
func service(r *request) error {
	o, err := r.body()
	if err != nil {
		return err
	}
	action, name := o.String("action"), o.String("service")
	if !slices.Contains([]string{"start", "stop", "restart"}, action) {
		return bad("action must be start, stop or restart")
	}
	parts := serviceName.FindStringSubmatch(name)
	if parts == nil || len(name) > 200 {
		return bad("Invalid service name: expected mon.<id>, mgr.<id>, mds.<id> or osd.<n>")
	}
	force := o["force"] == true
	numbered := parts[1] == "osd" && digits.MatchString(parts[2])
	id, err := strconv.ParseInt(parts[2], 10, 32)
	if numbered && err != nil { // too large a number, about which Ceph cannot be asked
		return bad("Invalid OSD id")
	}
	if err := r.load(); err != nil {
		return err
	}
	if action != "start" && numbered && !force {
		if v := r.mayAct(r.near(r.try("/cluster/status"), r.node), int(id), "stop"); !v.OK {
			why := noVerdict
			if v.known() {
				why = "Stopping " + name + " is not safe right now"
			}
			if v.Affected > 0 {
				why = fmt.Sprintf("Stopping %s would take %s PG(s) offline", name, loose.Text(v.Affected))
			}
			return coded(http.StatusConflict, "not_ok_to_stop", why, Row{"okToStop": v})
		}
	}
	upid, err := r.send("POST", at(r.node, "/ceph/"+action), proxmox.Form{{"service", name}})
	if err != nil {
		return err
	}
	return r.data(Row{"upid": upid, "node": r.node, "service": name, "action": action, "forced": force})
}

// ofOSD is ofNode for a route about one OSD.
func ofOSD(do func(*request, int) error, words wording) func(*api.Call) error {
	return func(c *api.Call) error {
		id, err := strconv.ParseInt(c.Param("osdid"), 10, 32)
		if err != nil || !digits.MatchString(c.Param("osdid")) {
			return bad("Invalid OSD id")
		}
		return ofNode("storage.admin", func(r *request) error { return do(r, int(id)) }, words)(c)
	}
}

func okToStop(r *request, id int) error {
	if err := r.load(); err != nil {
		return err
	}
	status, ok := r.try("/cluster/status").([]any)
	if !ok {
		return r.data(unknown([]int{id}, "Cluster status unreadable"))
	}
	if !slices.ContainsFunc(status, func(n any) bool { return rec(n)["type"] == "node" && rec(n)["name"] == r.node }) {
		return api.Refuse(http.StatusNotFound, "Node not found in this connection")
	}
	return r.data(r.mayAct(r.near(status, r.node), id, "stop"))
}

// actOnOSD takes an OSD in or out, or checks its data. Proxmox does this for
// every OSD of the cluster, whichever node it is asked on. So a caller whose
// permission covers only this node may act on its own OSDs alone.
func actOnOSD(r *request, id int) error {
	o, err := r.body()
	if err != nil {
		return err
	}
	action := o.String("action")
	if !slices.Contains([]string{"in", "out", "scrub", "deep-scrub"}, action) {
		return bad("action must be in, out, scrub or deep-scrub")
	}
	force := o["force"] == true
	if err := r.load(); err != nil {
		return err
	}
	if err := r.known(r.node); err != nil {
		return err
	}
	if r.Can("storage.admin", authz.Connection(r.id)) != nil {
		if _, err := r.hosts(id); err != nil {
			return err
		}
	}
	record := func(e audit.Entry) {
		e.Category, e.Action, e.ResourceType, e.ResourceID = "nodes", "ceph_osd", "node", r.node
		if _, err := r.Audit.Record(r.lasting(), e); err != nil {
			r.Log.Error("cannot write an audit row", "action", "ceph_osd", "error", err)
		}
	}
	if action == "out" && !force {
		if v := r.mayAct(r.near(r.try("/cluster/status"), r.node), id, "stop"); !v.OK {
			why := noVerdict
			if v.known() {
				why = fmt.Sprintf("Marking osd.%d out would take %s PG(s) offline", id, loose.Text(v.Affected))
			}
			record(audit.Entry{Status: audit.Failure, Error: "not_ok_to_stop", Details: Row{"detail": "ceph_osd_out", "osd": id, "okToStop": v}})
			return coded(http.StatusConflict, "not_ok_to_stop", why, Row{"okToStop": v})
		}
	}
	call, form := action, proxmox.Form(nil)
	if action == "deep-scrub" {
		call, form = "scrub", proxmox.Form{{"deep", "1"}}
	}
	upid, err := r.send("POST", at(r.node, fmt.Sprintf("/ceph/osd/%d/%s", id, call)), form)
	if err != nil {
		return err
	}
	record(audit.Entry{Details: Row{"detail": "ceph_osd_" + strings.ReplaceAll(action, "-", "_"), "osd": id, "action": action, "forced": action == "out" && force, "upid": upid}})
	return r.data(Row{"upid": upid, "node": r.node, "osd": id, "action": action})
}

// hosts finds an OSD of the node, and refuses one of another node.
func (r *request) hosts(id int) (osd, error) {
	tree, err := r.get(at(r.node, "/ceph/osd"))
	if err != nil {
		return osd{}, err
	}
	all := hostedBy(tree, r.node).osds
	i := slices.IndexFunc(all, func(o osd) bool { return o.ID == id })
	if i < 0 {
		return osd{}, bad(fmt.Sprintf("osd.%d is not hosted by %s", id, r.node))
	}
	return all[i], nil
}

// destroyOSD removes an OSD with its data. It must be on this node, out and
// stopped, and Ceph must say that the data is safe elsewhere. Then the right
// machine must answer over SSH, where the account must have the right to it.
func destroyOSD(r *request, id int) error {
	if err := r.load(); err != nil {
		return err
	}
	it, err := r.hosts(id)
	if err != nil {
		return err
	}
	if it.In || it.Status == "up" {
		return coded(http.StatusConflict, "OSD_NOT_OUT_DOWN", fmt.Sprintf("osd.%d must be out and stopped before it is destroyed", id), nil)
	}
	if v := r.mayAct(r.near(r.try("/cluster/status"), r.node), id, "destroy"); !v.OK {
		if !v.known() {
			return coded(http.StatusConflict, "OSD_NOT_SAFE", fmt.Sprintf("Ceph gave no verdict on destroying osd.%d", id), Row{"numNotOkPgs": nil})
		}
		return coded(http.StatusConflict, "OSD_NOT_SAFE", fmt.Sprintf("Destroying osd.%d is not safe yet", id), Row{"numNotOkPgs": v.Affected})
	}
	args := []string{"/usr/bin/pveceph", "osd", "destroy", strconv.Itoa(id)}
	if r.query("cleanup") == "1" {
		args = append(args, "--cleanup", "1")
	}
	s, err := r.shell(r.node)
	if err != nil {
		return err
	}
	if err := s.ready(args); err != nil {
		return err
	}
	return s.perform(job{args: args, tag: tagOf("ceph-osd-destroy", strconv.Itoa(id)), kind: "cephdestroyosd", about: fmt.Sprintf("osd.%d", id)})
}

// osdArgs is the command that makes an OSD, and the disk it goes on.
func osdArgs(o loose.Object) (args []string, device string, err error) {
	device = o.String("dev")
	if !blockDevice.MatchString(device) {
		return nil, "", bad("Invalid device: a /dev path of the node is expected")
	}
	args = []string{"/usr/bin/pveceph", "osd", "create", device}
	same := false
	for _, side := range [][3]string{{"DB", "db", "--db_dev"}, {"WAL", "wal", "--wal_dev"}} {
		label, dev, size := side[0], o[side[1]+"Dev"], o[side[1]+"SizeGiB"]
		if blank(dev) {
			if !blank(size) {
				return nil, "", bad("A " + label + " size needs a " + label + " device")
			}
			continue
		}
		if !blockDevice.MatchString(text(dev)) {
			return nil, "", bad("Invalid " + label + " device")
		}
		args = append(args, side[2], text(dev))
		same = same || text(dev) == device
		if blank(size) {
			continue
		}
		n, ok := loose.Integer(size)
		if !ok || n < 1 || n > 65536 {
			return nil, "", bad("The " + label + " size must be a whole number of GiB from 1 to 65536")
		}
		args = append(args, side[2]+"_size", strconv.Itoa(n))
	}
	if same {
		return nil, "", bad("The DB and WAL devices must differ from the OSD device")
	}
	if o["encrypted"] == true {
		args = append(args, "--encrypted", "1")
	}
	if class := o["deviceClass"]; !blank(class) {
		if !deviceClass.MatchString(text(class)) {
			return nil, "", bad("Invalid device class")
		}
		args = append(args, "--crush-device-class", text(class))
	}
	return args, device, nil
}

func createOSD(r *request) error {
	o, err := r.body()
	if err != nil {
		return err
	}
	args, device, err := osdArgs(o)
	if err != nil {
		return err
	}
	s, err := r.reach()
	if err != nil {
		return err
	}
	if err := s.ready(args); err != nil {
		return err
	}
	name := strings.TrimPrefix(device, "/dev/")
	return s.perform(job{args: args, tag: tagOf("ceph-osd-create", name), kind: "cephcreateosd", about: name})
}

// disks lists the disks an OSD can go on, and those that can hold its journal.
func disks(r *request) error {
	s, err := r.reach()
	if err != nil {
		return err
	}
	var all, journal any
	together(
		func() { all, err = r.get(at(r.node, "/disks/list")) },
		func() { journal = r.try(at(r.node, "/disks/list?type=journal_disks")) },
	)
	if err != nil {
		return err
	}
	verdict, _, err := s.allows([]string{"/usr/bin/pveceph", "osd", "create", "/dev/sdb"})
	if err != nil {
		return err
	}
	return r.data(Row{"disks": disksIn(all, true), "journalDisks": disksIn(journal, false), "ssh": verdict})
}

func disksIn(all any, unused bool) []Row {
	out := []Row{}
	for _, d := range list(all) {
		d := rec(d)
		id, ok := loose.Numeric(d["osdid"])
		if ok && id >= 0 || !blockDevice.MatchString(text(d["devpath"])) || unused && loose.Truthy(d["used"]) {
			continue
		}
		bytes, _ := loose.Numeric(d["size"])
		out = append(out, Row{
			"devpath": d["devpath"], "sizeBytes": bytes, "model": loose.Text(d["model"]), "serial": loose.Text(d["serial"]),
			"type": loose.Text(d["type"]), "wearout": loose.Text(d["wearout"]),
		})
	}
	return out
}

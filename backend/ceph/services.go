package ceph

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Metadata servers, filesystems and the removal of services are not in the old
// interface. They are described in docs/ceph.md.

var (
	mdsID          = regexp.MustCompile(`^[a-zA-Z](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$`) // Proxmox takes none that starts with a digit
	fileSystemName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// opinion is what Ceph says about an action on one service. Safe is nil when it
// could not be asked, which never counts as safe.
type opinion struct {
	Safe *bool  `json:"safe"`
	Text string `json:"text"`
}

func (o opinion) fine() bool { return o.Safe != nil && *o.Safe }

// ask lets Ceph judge an action. It has none about managers, nor about the
// destruction of a metadata server, for which it is asked about a stop.
func (r *request) ask(kind, id, action string) opinion {
	if kind == "mds" {
		action = "stop"
	}
	answer, err := r.get(at(r.node, "/ceph/cmd-safety?service="+kind+"&id="+proxmox.Escape(id)+"&action="+action))
	safe, ok := rec(answer)["safe"].(bool)
	if err != nil || !ok {
		r.Log.Warn("ceph: no opinion on a service", "connection", r.id, "service", kind+"."+id, "action", action, "error", err)
		return opinion{Text: "Ceph could not be asked."}
	}
	return opinion{&safe, text(rec(answer)["status"])}
}

func safety(r *request) error {
	parts, action := serviceName.FindStringSubmatch(r.query("service")), r.query("action")
	if parts == nil || len(parts[0]) > 200 || action != "stop" && action != "destroy" {
		return bad("Give a service, such as osd.3, and stop or destroy")
	}
	if err := r.load(); err != nil {
		return err
	}
	if parts[1] != "mgr" {
		return r.data(r.ask(parts[1], parts[2], action))
	}
	others, _, err := r.others("mgr", parts[2])
	if err != nil {
		return err
	}
	safe := others > 0
	return r.data(opinion{&safe, managersLeft(others)})
}

func managersLeft(n int) string {
	if n == 0 {
		return "It is the only manager. Without one Ceph goes on storing data, but shows no numbers and changes no placement groups."
	}
	return fmt.Sprintf("Other managers: %d.", n)
}

// others counts the other services of a kind that run, and tells whether this
// node has the one that is asked about.
func (r *request) others(kind, id string) (others int, here bool, err error) {
	all, err := r.get(at(r.node, "/ceph/"+kind))
	if err != nil {
		return 0, false, err
	}
	for _, s := range list(all) {
		s := rec(s)
		switch {
		case s["name"] == id:
			here = sameHost(text(s["host"]), r.node)
		case text(s["state"]) != "stopped" && text(s["state"]) != "unknown":
			others++
		}
	}
	return others, here, nil
}

// removeService destroys a monitor, a manager or a metadata server. A monitor
// goes only when Ceph says that the others suffice. For the other two, whose
// loss loses no data, the caller may insist.
func removeService(r *request) error {
	name := r.Param("service")
	parts := serviceName.FindStringSubmatch(name)
	if parts == nil || len(name) > 200 || parts[1] == "osd" {
		return bad("Invalid service name: expected mon.<id>, mgr.<id> or mds.<id>")
	}
	kind, id := parts[1], parts[2]
	if err := r.load(); err != nil {
		return err
	}
	others, here, err := r.others(kind, id)
	if err != nil {
		return err
	}
	if !here {
		return bad(name + " is not on " + r.node)
	}
	yes := others > 0
	says := opinion{&yes, managersLeft(others)}
	if kind != "mgr" {
		says = r.ask(kind, id, "destroy")
	}
	force := r.query("force") == "1" && kind != "mon"
	if !says.fine() && !force {
		return coded(http.StatusConflict, "NOT_SAFE", "Ceph does not agree that "+name+" goes: "+or(says.Text, "it gives no reason").(string), Row{"canInsist": kind != "mon"})
	}
	upid, err := r.send("DELETE", at(r.node, "/ceph/"+kind+"/"+proxmox.Escape(id)), nil)
	if err != nil {
		return err
	}
	return r.data(Row{"upid": upid, "node": r.node, "service": name, "forced": force && !says.fine()})
}

// addFileServer makes a metadata server, named after its node unless a name is
// given. A node may have several.
func addFileServer(r *request) error {
	o, err := r.body()
	if err != nil {
		return err
	}
	name := r.node
	if !blank(o["name"]) {
		name = text(o["name"])
	}
	if !mdsID.MatchString(name) || len(name) > 200 {
		return bad(`"` + name + `" cannot name a metadata server: letters, digits and dashes only, and a letter first`)
	}
	if err := r.load(); err != nil {
		return err
	}
	upid, err := r.send("POST", at(r.node, "/ceph/mds/"+proxmox.Escape(name)), proxmox.Form{})
	if err != nil {
		return err
	}
	return r.data(Row{"upid": upid, "node": r.node, "service": "mds." + name})
}

func fileSystems(r *request) error {
	if err := r.load(); err != nil {
		return err
	}
	nodes, err := r.online()
	if err != nil {
		return err
	}
	_, all, _, err := firstAble(nodes, func(node string) (any, error) { return r.get(at(node, "/ceph/fs")) })
	if err != nil {
		return err
	}
	storages, err := r.get("/storage")
	if err != nil {
		return err
	}
	out := []Row{}
	for _, f := range list(all) {
		f := rec(f)
		pools := list(f["data_pools"])
		if len(pools) == 0 {
			pools = []any{f["data_pool"]}
		}
		_, used := usedBy(storages, text(f["name"]), len(list(all)) == 1)
		out = append(out, Row{"name": f["name"], "metadataPool": f["metadata_pool"], "dataPools": pools, "storages": used})
	}
	return r.data(out)
}

// usedBy lists the storages of the cluster on a filesystem, and those that are
// switched on. One that names no filesystem is on the usual one, which is only
// certain when there is no other.
func usedBy(storages any, name string, only bool) (on, all []string) {
	on, all = []string{}, []string{}
	for _, s := range list(storages) {
		s := rec(s)
		fs, named := s["fs-name"]
		if s["type"] != "cephfs" || loose.Truthy(s["monhost"]) || named && fs != name {
			continue
		}
		label := text(s["storage"])
		if !named && !only {
			label += " (perhaps)"
		}
		all = append(all, label)
		if !loose.Truthy(s["disable"]) {
			on = append(on, label)
		}
	}
	return on, all
}

func addFileSystem(r *request) error {
	o, err := r.body()
	if err != nil {
		return err
	}
	name := o.String("name")
	if !fileSystemName.MatchString(name) {
		return bad("Name: letters, digits, dot, dash and underscore, 64 characters at most")
	}
	groups := 32
	if !blank(o["groups"]) {
		n, ok := whole(o["groups"], 8, 32768)
		if !ok {
			return bad("Placement groups must be a whole number from 8 to 32768")
		}
		groups = n
	}
	storage := map[bool]string{true: "1", false: "0"}[o["addStorage"] == true]
	if err := r.load(); err != nil {
		return err
	}
	nodes, err := r.online()
	if err != nil {
		return err
	}
	return r.through(nodes, "POST", "/ceph/fs/"+proxmox.Escape(name), proxmox.Form{{"pg_num", fmt.Sprint(groups)}, {"add-storage", storage}})
}

// deleteFileSystem destroys a filesystem with everything in it. No storage that
// is switched on may still use it. The pools go only when that is asked for.
func deleteFileSystem(r *request) error {
	name := r.Param("fs")
	if !fileSystemName.MatchString(name) {
		return bad("Invalid name")
	}
	if err := r.load(); err != nil {
		return err
	}
	nodes, err := r.online()
	if err != nil {
		return err
	}
	_, all, _, err := firstAble(nodes, func(node string) (any, error) { return r.get(at(node, "/ceph/fs")) })
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(list(all), func(f any) bool { return rec(f)["name"] == name }) {
		return bad("There is no filesystem " + name)
	}
	storages, err := r.get("/storage")
	if err != nil {
		return err
	}
	if on, _ := usedBy(storages, name, len(list(all)) == 1); len(on) > 0 {
		return coded(http.StatusConflict, "STORAGES_USE_IT", "Storages still use it: "+strings.Join(on, ", ")+". Switch them off first.", Row{"storages": on})
	}
	var options []string
	if r.query("removePools") == "1" {
		options = append(options, "remove-pools=1")
	}
	if r.query("removeStorages") == "1" {
		options = append(options, "remove-storages=1")
	}
	path := "/ceph/fs/" + proxmox.Escape(name)
	if len(options) > 0 {
		path += "?" + strings.Join(options, "&") // Proxmox takes no form with a DELETE
	}
	err = r.through(nodes, "DELETE", path, nil)
	if err != nil && unknownCall(err) {
		return coded(http.StatusNotImplemented, "PROXMOX_TOO_OLD", "This version of Proxmox cannot remove a filesystem from here. Run pveceph fs destroy "+name+" on a node.", nil)
	}
	return err
}

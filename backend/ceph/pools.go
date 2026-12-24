package ceph

import (
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const (
	maxCopies = 7
	// Proxmox would start with 128 placement groups, which is too many for a
	// small cluster. The autoscaler raises the number.
	firstGroups = "32"

	oneCopy     = "Min. size 1 accepts writes on a single copy: confirm it explicitly"
	wrongLeast  = "Min. size must be a whole number from 1 to the size"
	wrongCopies = "Size must be a whole number from 1 to 7"
)

var (
	poolName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	ruleName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

func blank(v any) bool { return v == nil || v == "" }

// whole reads a whole number, or a text that holds one.
func whole(v any, least, most int) (int, bool) {
	switch v.(type) {
	case float64, string:
		n, ok := loose.Whole(v)
		return n, ok && v != "" && n >= least && n <= most
	}
	return 0, false
}

// poolFields checks what a new pool and a change have in common.
func poolFields(o loose.Object) (basic, extra proxmox.Form, err error) {
	size, ok := whole(o["size"], 1, maxCopies)
	if !ok {
		return nil, nil, bad(wrongCopies)
	}
	least, ok := whole(o["minSize"], 1, size)
	if !ok {
		return nil, nil, bad(wrongLeast)
	}
	if least == 1 && o["allowSingleCopy"] != true {
		return nil, nil, bad(oneCopy)
	}
	mode, _ := given(o["autoscale"], "on").(string)
	if !slices.Contains([]string{"on", "warn", "off"}, mode) {
		return nil, nil, bad("PG autoscale mode must be on, warn or off")
	}
	basic = proxmox.Form{{"size", strconv.Itoa(size)}, {"min_size", strconv.Itoa(least)}, {"pg_autoscale_mode", mode}}
	if rule := o["crushRule"]; !blank(rule) {
		if !ruleName.MatchString(text(rule)) {
			return nil, nil, bad("Invalid CRUSH rule name")
		}
		extra.Add("crush_rule", text(rule))
	}
	ratio, size64 := o["targetRatio"], o["targetSizeGiB"]
	if !blank(ratio) && !blank(size64) {
		return nil, nil, bad("Set a target ratio or a target size, not both")
	}
	if !blank(ratio) {
		n, ok := loose.Numeric(ratio)
		if !ok || !(n >= 0 && n <= 1) {
			return nil, nil, bad("Target ratio must be between 0 and 1")
		}
		extra.Add("target_size_ratio", loose.Text(math.Abs(n)))
	}
	if !blank(size64) {
		n, ok := whole(size64, 1, 1<<20)
		if !ok {
			return nil, nil, bad("Target size must be a whole number of GiB")
		}
		extra.Add("target_size", strconv.Itoa(n<<30))
	}
	return basic, extra, nil
}

func newPool(o loose.Object) (proxmox.Form, error) {
	name, application := o.String("name"), text(given(o["application"], "rbd"))
	if !poolName.MatchString(name) {
		return nil, bad("Pool name: letters, digits, dot, dash and underscore, 64 characters at most")
	}
	if !slices.Contains([]string{"rbd", "cephfs", "rgw"}, application) {
		return nil, bad("Application must be rbd, cephfs or rgw")
	}
	basic, extra, err := poolFields(o)
	if err != nil {
		return nil, err
	}
	storages := "1"
	if o["addStorage"] == false {
		storages = "0"
	}
	form := append(proxmox.Form{{"name", name}, {"pg_num", firstGroups}}, append(basic, extra...)...)
	return append(form, [2]string{"application", application}, [2]string{"add_storages", storages}), nil
}

// online returns the nodes a change of the whole cluster may go through.
func (r *request) online() ([]string, error) {
	nodes := r.orderIn(r.try("/cluster/status"))
	if len(nodes) == 0 {
		return nil, api.Refuse(http.StatusServiceUnavailable, "No node of the cluster is online")
	}
	return nodes, nil
}

// through sends a change to the first node that can make it. A node without a
// monitor refuses before it does anything.
func (r *request) through(nodes []string, method, path string, form proxmox.Form) error {
	node, upid, _, err := firstAble(nodes, func(node string) (any, error) { return r.send(method, at(node, path), form) })
	if err != nil {
		return err
	}
	return r.data(Row{"upid": upid, "node": node})
}

func addPool(r *request) error {
	o, err := r.body()
	if err != nil {
		return err
	}
	if err := r.load(); err != nil {
		return err
	}
	form, err := newPool(o)
	if err != nil {
		return err
	}
	nodes, err := r.online()
	if err != nil {
		return err
	}
	return r.through(nodes, "POST", "/ceph/pool", form)
}

func (r *request) pool() (path string, err error) {
	name := r.Param("pool")
	if !poolName.MatchString(name) {
		return "", bad("Invalid pool name")
	}
	return "/ceph/pool/" + proxmox.Escape(name), r.load()
}

func changePool(r *request) error {
	path, err := r.pool()
	if err != nil {
		return err
	}
	o, err := r.body()
	if err != nil {
		return err
	}
	basic, extra, err := poolFields(o)
	if err != nil {
		return err
	}
	nodes, err := r.online()
	if err != nil {
		return err
	}
	return r.through(nodes, "PUT", path, append(basic, extra...))
}

// deletePool destroys a pool with its data. It refuses while a storage of this
// cluster on the pool holds a disk of a guest, or cannot be read. Another
// cluster that uses the same Ceph is not seen.
func deletePool(r *request) error {
	path, err := r.pool()
	if err != nil {
		return err
	}
	nodes, err := r.online()
	if err != nil {
		return err
	}
	disks, unread, err := r.guestDisks(nodes[0], r.Param("pool"))
	if err != nil {
		return err
	}
	if len(disks) > 0 {
		return coded(http.StatusConflict, "POOL_HAS_GUEST_DISKS", "The pool still holds guest disks", Row{"disks": disks})
	}
	if len(unread) > 0 {
		return coded(http.StatusConflict, "POOL_GUESTS_UNKNOWN", "The content of a storage of the pool could not be read", Row{"storages": unread})
	}
	if r.query("removeStorages") == "1" {
		path += "?remove_storages=1" // Proxmox takes no form with a DELETE
	}
	return r.through(nodes, "DELETE", path, nil)
}

func (r *request) guestDisks(node, pool string) (disks, unread []string, err error) {
	storages, err := r.get("/storage")
	if err != nil {
		return nil, nil, err
	}
	for _, s := range list(storages) {
		s := rec(s)
		name, ok := s["storage"].(string)
		if !ok || s["type"] != "rbd" || given(s["pool"], name) != pool {
			continue
		}
		content, err := r.get(at(node, "/storage/"+proxmox.Escape(name)+"/content"))
		if err != nil {
			unread = append(unread, name)
		}
		for _, v := range list(content) {
			kind := rec(v)["content"]
			if id, ok := rec(v)["volid"].(string); ok && (kind == "images" || kind == "rootdir") {
				disks = append(disks, id)
			}
		}
	}
	return disks, unread, nil
}

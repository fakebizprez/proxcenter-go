package clusters

import (
	"cmp"
	"context"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

var (
	idSuffix  = regexp.MustCompile(`/([0-9]+)$`)
	vmDisk    = regexp.MustCompile(`^((scsi|virtio|ide|sata)[0-9]+|efidisk0|tpmstate0)$`)
	ctDisk    = regexp.MustCompile(`^(rootfs|mp[0-9]+)$`)
	noDisk    = regexp.MustCompile(`^(none|cdrom)$|:iso/|(?i:\.iso)$`)
	sizeForm  = regexp.MustCompile(`(?i)^([0-9]+(?:\.[0-9]+)?)(?:([KMGT])(?:iB)?)?$`)
	tagBreaks = regexp.MustCompile(`[;,\s]+`)
)

// driveSize returns the size= option of a drive in bytes, or 0.
func driveSize(drive string) float64 {
	for option := range strings.SplitSeq(drive, ",") {
		size, ok := strings.CutPrefix(option, "size=")
		if !ok {
			continue
		}
		m := sizeForm.FindStringSubmatch(strings.TrimSpace(size))
		if m == nil {
			return 0
		}
		n, _ := strconv.ParseFloat(m[1], 64)
		if m[2] != "" {
			n *= math.Pow(1024, float64(strings.Index(" KMGT", strings.ToUpper(m[2]))))
		}
		return loose.Round(n, 0)
	}
	return 0
}

// diskSum adds the sizes of the disks in the configuration of a guest.
func diskSum(config row, kind string) (sum float64) {
	for key, v := range config {
		line, ok := v.(string)
		volume, _, _ := strings.Cut(line, ",")
		if !ok || kind == "lxc" && !ctDisk.MatchString(key) || kind == "qemu" && (!vmDisk.MatchString(key) || noDisk.MatchString(strings.TrimSpace(volume))) {
			continue
		}
		sum += driveSize(line)
	}
	return sum
}

// diskTotals remembers how large all disks of a guest are, because reading it
// takes a request for each guest. The list of guests never waits for that: it
// shows what is known, and a missing figure is there the next time.
type diskTotals struct {
	mu    sync.Mutex
	known map[string]total
	busy  map[string]bool
}

type total struct {
	bytes, maxdisk float64
	until          time.Time
}

const totalsLast = 15 * time.Minute

// add puts the known figures on the guests, and reads those that are missing or
// old behind the answer. Guests of a node that is down are left as they are.
func (d *diskTotals) add(k cluster, guests []row, online tenant.Set) {
	now, stale := time.Now(), []row{}
	key := func(g row) string { return k.id + "::" + text(g["type"]) + "/" + loose.Text(g["vmid"]) }
	d.mu.Lock()
	for name, t := range d.known {
		if now.After(t.until.Add(totalsLast)) {
			delete(d.known, name) // of a guest nobody lists any more
		}
	}
	for _, g := range guests {
		name := key(g)
		t, ok := d.known[name]
		maxdisk, _ := loose.Numeric(g["maxdisk"])
		if ok {
			g["diskTotal"] = t.bytes
		}
		// Another size of the boot disk means that the sum is wrong too.
		if (!ok || now.After(t.until) || t.maxdisk != maxdisk) && g["vmid"] != nil && !d.busy[name] && online.Has(text(g["node"])) {
			d.busy[name] = true
			stale = append(stale, row{"key": name, "type": g["type"], "vmid": g["vmid"], "node": g["node"], "maxdisk": maxdisk})
		}
	}
	d.mu.Unlock()
	if len(stale) == 0 {
		return
	}
	ctx, stop := context.WithTimeout(context.WithoutCancel(k.ctx), 5*time.Minute)
	k.ctx = ctx
	go func() {
		defer stop()
		each(len(stale), func(i int) {
			g := stale[i]
			v, err := k.get("/nodes/" + proxmox.Escape(text(g["node"])) + "/" + text(g["type"]) + "/" + proxmox.Escape(loose.Text(g["vmid"])) + "/config")
			config, ok := v.(row)
			d.mu.Lock()
			defer d.mu.Unlock()
			delete(d.busy, text(g["key"]))
			if err == nil && ok {
				d.known[text(g["key"])] = total{diskSum(config, text(g["type"])), g["maxdisk"].(float64), time.Now().Add(totalsLast)}
			}
		})
	}()
}

// guestRow is a guest as the inventory of the interface shows it.
func guestRow(r row) row {
	vmid := loose.Text(r["vmid"])
	if vmid == "" {
		if m := idSuffix.FindStringSubmatch(loose.Text(r["id"])); m != nil {
			vmid = m[1]
		}
	}
	kind := text(r["type"])
	out := row{"type": kind, "pool": or(r["pool"], nil), "template": r["template"] == 1.0 || r["template"] == true}
	for _, key := range []string{"node", "status", "cpu", "maxcpu", "mem", "maxmem", "disk", "maxdisk", "uptime"} {
		if v, ok := r[key]; ok {
			out[key] = v
		}
	}
	tags := tenant.Tags(r["tags"])
	if tags == nil {
		tags = []string{}
	}
	out["tags"] = tags
	fallback := "—"
	if vmid != "" {
		fallback = "VM " + vmid
		if n, err := strconv.ParseFloat(vmid, 64); err == nil {
			out["vmid"] = n
		}
	}
	out["name"] = first(r["name"], r["node"], r["storage"], fallback)
	if id := loose.Text(r["id"]); id != "" {
		out["id"] = kind + "-" + id
	} else {
		if vmid == "" {
			vmid = loose.Text(first(r["node"], r["name"], "unknown"))
		}
		out["id"] = kind + "-" + vmid
	}
	return out
}

func (d *diskTotals) resources(c *api.Call) error {
	if _, err := c.Scope(viewVM); err != nil {
		return err
	}
	k, err := load(c)
	if err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	rows, _, err := k.rows("/cluster/resources")
	if err != nil {
		return err
	}
	online, guests := tenant.Set{}, []row{}
	for _, r := range rows {
		if r["type"] == "node" && r["status"] == "online" {
			online[text(r["node"])] = struct{}{}
		}
	}
	if _, masked := infra.Mask(); masked {
		rows = visible(infra, k.id, rows)
	}
	for _, r := range rows {
		if isGuest(r) {
			guests = append(guests, guestRow(r))
		}
	}
	if guests, err = allowed(c, k.id, guests); err != nil {
		return err
	}
	d.add(k, guests, online)
	return c.JSON(http.StatusOK, data{guests})
}

func snapshots(c *api.Call) error {
	k, err := open(c, viewVM)
	if err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	rows, _, err := k.rows("/cluster/resources")
	if err != nil {
		return err
	}
	node := c.R.URL.Query().Get("node")
	guests := slices.DeleteFunc(visible(infra, k.id, rows), func(g row) bool { return node != "" && g["node"] != node })
	lists := make([][]row, len(guests))
	each(len(guests), func(i int) {
		g := guests[i]
		kind, vmid := text(g["type"]), loose.Text(g["vmid"])
		// A guest that cannot be read must not hide the others.
		found, _, _ := k.rows("/nodes/" + proxmox.Escape(text(g["node"])) + "/" + kind + "/" + proxmox.Escape(vmid) + "/snapshot")
		for _, s := range found {
			if s["name"] != "current" {
				lists[i] = append(lists[i], row{"vmid": g["vmid"], "vmName": or(g["name"], kind+"/"+vmid), "vmType": kind, "vmStatus": or(g["status"], "unknown"), "node": g["node"],
					"name": s["name"], "description": or(s["description"], ""), "snaptime": or(s["snaptime"], 0.0), "vmstate": loose.Truthy(s["vmstate"]), "parent": or(s["parent"], nil)})
			}
		}
	})
	with := 0
	for _, l := range lists {
		if len(l) > 0 {
			with++
		}
	}
	all := append([]row{}, slices.Concat(lists...)...)
	slices.SortStableFunc(all, func(a, b row) int {
		x, _ := loose.Numeric(a["snaptime"])
		y, _ := loose.Numeric(b["snaptime"])
		return cmp.Compare(y, x)
	})
	return c.JSON(http.StatusOK, data{row{"snapshots": all, "totalCount": len(all), "vmCount": with}})
}

// property reads a field of an option, which Proxmox gives as an object or as
// "field=value,field=value".
func property(option any, field string) any {
	switch o := option.(type) {
	case row:
		return o[field]
	case string:
		for part := range strings.SplitSeq(o, ",") {
			if key, value, ok := strings.Cut(part, "="); ok && strings.TrimSpace(key) == field {
				return value
			}
		}
	}
	return nil
}

func splitTags(v any) (out []string) {
	if all, ok := v.(list); ok {
		for _, v := range all {
			out = append(out, splitTags(v)...)
		}
		return out
	}
	for _, tag := range tagBreaks.Split(loose.Text(v), -1) {
		if tag != "" {
			out = append(out, tag)
		}
	}
	return out
}

// tagRules are the options "User Tag Access" and "Registered Tags" of a
// datacenter. Proxmox does not apply them to ProxCenter, whose token is
// privileged, so ProxCenter repeats its rules (PVE::GuestHelpers).
type tagRules struct {
	mode               string // free, list, existing or none
	listed, registered tenant.Set
	caseSensitive      bool
}

func (t tagRules) set(tags []string) tenant.Set {
	out := tenant.Set{}
	for _, tag := range tags {
		if !t.caseSensitive {
			tag = strings.ToLower(tag)
		}
		out[tag] = struct{}{}
	}
	return out
}

func readTagRules(options row) tagRules {
	access := options["user-tag-access"]
	var t tagRules
	t.mode = loose.Text(first(property(access, "user-allow"), "free"))
	if !slices.Contains([]string{"free", "list", "existing", "none"}, t.mode) {
		t.mode = "free"
	}
	sensitive := loose.Text(property(options["tag-style"], "case-sensitive"))
	t.caseSensitive = sensitive == "1" || sensitive == "true"
	t.listed = t.set(splitTags(property(access, "user-allow-list")))
	t.registered = t.set(splitTags(options["registered-tags"]))
	return t
}

// allowed returns the tags a user may set, given those on the guests they see.
func (t tagRules) allowed(privileged bool, used tenant.Set) tenant.Set {
	out := tenant.Set{}
	add := func(tags tenant.Set) {
		for tag := range tags {
			out[tag] = struct{}{}
		}
	}
	if t.mode != "none" || privileged {
		add(t.listed)
	}
	if t.mode == "free" || t.mode == "existing" || privileged {
		add(used)
	}
	if privileged {
		add(t.registered)
		return out
	}
	for tag := range t.registered {
		delete(out, tag)
	}
	return out
}

func tagAccess(c *api.Call) error {
	if _, err := c.Scope(viewVM); err != nil {
		return err
	}
	k, err := load(c)
	if err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	v, err := k.get("/cluster/options")
	if err != nil {
		return err
	}
	options, _ := v.(row)
	rows, _, err := k.rows("/cluster/resources?type=vm")
	if err != nil {
		return err
	}
	guests, err := allowed(c, k.id, visible(infra, k.id, rows))
	if err != nil {
		return err
	}
	var used []string
	for _, g := range guests {
		used = append(used, splitTags(g["tags"])...)
	}
	rules, privileged := readTagRules(options), c.Can(manage, authz.Connection(k.id)) == nil
	onGuests := rules.set(used)
	may, locked := rules.allowed(privileged, onGuests), tenant.Set{}
	if !privileged {
		if len(guests) == 0 {
			may = nil // who sees no guest here learns no tag either
		}
		for tag := range onGuests {
			if rules.registered.Has(tag) {
				locked[tag] = struct{}{}
			}
		}
	}
	return c.JSON(http.StatusOK, data{row{"userAllow": rules.mode, "privileged": privileged, "freeform": rules.mode == "free", "allowedTags": sorted(may), "lockedTags": sorted(locked), "caseSensitive": rules.caseSensitive}})
}

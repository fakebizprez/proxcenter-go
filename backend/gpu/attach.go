package gpu

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
)

var (
	vmidForm = regexp.MustCompile(`^\d{1,9}$`)
	slotForm = regexp.MustCompile(`^hostpci(\d|1[0-5])$`)
	nodeForm = regexp.MustCompile(`^[A-Za-z0-9.-]{1,63}$`)
)

// clusterKey is the lock on the cards of a cluster. The provider and every
// virtual datacenter want the same ones. Whoever also needs the lock of a
// virtual datacenter takes that one first.
func clusterKey(connection string) string { return "gpu-conn:" + connection }

func act(c *api.Call) error {
	if err := provider(c); err != nil {
		return err
	}
	o, err := loose.Read(c.R.Body)
	if err != nil {
		return errBody
	}
	vmid := loose.Text(o["vmid"])
	if !vmidForm.MatchString(vmid) {
		return errBody
	}
	card, hasCard := o["deviceKey"].(string)
	part, hasPart := o["profile"].(string)
	connection, hasConnection := o["connId"].(string)
	node, slot := o.String("node"), o.String("hostpci")
	switch {
	case o["action"] == "attach" && hasCard && len(card) < 200 && (o["profile"] == nil || hasPart && partForm.MatchString(part)):
		return attach(c, card, vmid, part)
	case o["action"] == "release" && hasConnection && nodeForm.MatchString(node) && slotForm.MatchString(slot):
		return release(c, connection, node, vmid, slot)
	}
	return errBody
}

func attach(c *api.Call, key, vmid, part string) error {
	connection, _, _ := strings.Cut(key, ":")
	unlock, err := quota.Lock(c.Context(), clusterKey(connection))
	if err != nil {
		return err
	}
	defer unlock()
	inv, d, err := shownCardOf(c, key)
	if err != nil {
		return err
	}
	if err := c.Can("vm.config.hardware", authz.VM(connection, d.Node, "qemu", vmid)); err != nil {
		return err
	}
	if slices.ContainsFunc(inv.Held, func(h Held) bool { return h.Card.Key == key && h.VMID == vmid }) {
		return code(http.StatusConflict, "already_attached")
	}
	if d.Splits() && part == "" {
		return code(http.StatusBadRequest, "profile_required")
	}
	if !d.Splits() && part != "" {
		return code(http.StatusConflict, "not_vgpu_capable")
	}
	conn, err := open(c, connection)
	if err != nil {
		return err
	}
	rows, err := pendingRows(c.Context(), c.Kit, conn, d.Node, vmid)
	if err != nil {
		return code(http.StatusConflict, "vm_not_on_node")
	}
	now := afterStart(rows).values
	if now["template"] == 1.0 || now["template"] == "1" {
		return code(http.StatusConflict, "vm_is_template")
	}
	if nextSlot(now) == "" {
		return errNoSlot
	}
	if err := withinLines(c, conn, inv, d, vmid, part); err != nil {
		return err
	}
	out, err := give(c, conn, d, vmid, now, part, func() error { return c.Can("node.manage", authz.Node(connection, d.Node)) })
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{out})
}

// withinLines refuses a card for a guest of a virtual datacenter that has used
// up its line. A datacenter without lines has no limit.
func withinLines(c *api.Call, conn proxmox.Connection, inv *Inventory, d *Card, vmid, part string) error {
	rows, err := proxmox.Get[[]map[string]any](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		c.Log.Error("cannot tell the pool of a guest that gets a card", "connection", conn.ID, "vmid", vmid, "error", err)
		return errUnclear
	}
	pool := ""
	for _, r := range rows {
		if loose.Text(r["vmid"]) == vmid {
			pool = loose.Text(r["pool"])
			break
		}
	}
	if pool == "" {
		return nil
	}
	l, err := linesOf(c, conn.ID, pool)
	if err != nil || l == nil {
		return err
	}
	want := need{model: d.Model(), part: part != ""}
	if want.part {
		return errUnclear
	}
	at := l.line(want)
	used, count, name := 0, 0, orElse(d.Name, "")
	if at != nil {
		used, count, name = l.used(inv, "")[at.ID], at.Count, at.Name
	}
	if at != nil && used+1 <= count {
		return nil
	}
	return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{
		"error": "quota_exceeded", "used": used, "count": count, "line": map[string]any{"kind": "whole", "modelName": name, "profileName": ""},
	}}
}

func release(c *api.Call, connection, node, vmid, slot string) error {
	if err := c.Can("vm.config.hardware", authz.VM(connection, node, "qemu", vmid)); err != nil {
		return err
	}
	none := code(http.StatusNotFound, "allocation_not_found")
	list, err := inventories(c, connection)
	if err != nil {
		return err
	}
	if len(list) == 0 || connection == "" {
		return none
	}
	g, err := c.Grants()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(list[0].Held, func(h Held) bool {
		return h.VMID == vmid && h.Card.Node == node && h.Slot == slot && h.Card.IsGPU() && h.may(g, "vm.view", connection)
	}) {
		return none
	}
	conn, err := open(c, connection)
	if err != nil {
		return err
	}
	rows, err := pendingRows(c.Context(), c.Kit, conn, node, vmid)
	if err != nil {
		return none
	}
	type done struct {
		Slot    string `json:"hostpci"`
		Pending bool   `json:"pending"`
	}
	now := afterStart(rows)
	if now.leaving[slot] {
		return c.JSON(http.StatusOK, data{done{slot, true}})
	}
	if now.values[slot] == nil {
		return none
	}
	pending, err := take(c, conn, node, vmid, slot, now.values)
	if errors.Is(err, errByAddress) {
		return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": "raw_passthrough", "command": "qm set " + vmid + " --delete " + slot}}
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{done{slot, pending}})
}

// nextSlot returns the first free place for a card, or "".
func nextSlot(config map[string]any) string {
	for i := range 16 {
		if slot := hostpciSlot(i); config[slot] == nil {
			return slot
		}
	}
	return ""
}

type given struct {
	Slot    string `json:"hostpci"`
	Mapping string `json:"mapping"`
	Created bool   `json:"mappingCreated"`
	Part    string `json:"profile,omitempty"`
	Pending bool   `json:"pending"` // the guest gets it at its next start
}

var errNoPart = code(http.StatusConflict, "profile_unavailable")

// give writes a card, or a part of it, into the configuration of a guest.
// Proxmox lets an API token name a card only by a mapping, so one is made for a
// card without, if mayMap allows it.
func give(c *api.Call, conn proxmox.Connection, d *Card, vmid string, now map[string]any, part string, mayMap func() error) (given, error) {
	out := given{Slot: nextSlot(now), Part: part}
	if out.Slot == "" {
		return out, errNoSlot
	}
	names := d.Mappings
	if part != "" {
		names = d.SplitMappings
	}
	if len(names) > 0 {
		out.Mapping = names[0]
	} else {
		if err := mayMap(); err != nil {
			return out, err
		}
		form, name := mapWhole(d)
		if part != "" {
			form, name = mapParts(d)
		}
		if form == nil {
			return out, code(http.StatusConflict, "device_ids_unknown")
		}
		if _, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "POST", Path: "/cluster/mapping/pci", Body: form}); err != nil {
			c.Log.Error("cannot make a mapping for a card", "connection", conn.ID, "card", d.Key, "error", err)
			return out, code(http.StatusBadGateway, "mapping_failed")
		}
		out.Mapping, out.Created = name, true
	}
	value := "mapping=" + out.Mapping
	if part != "" {
		value += ",mdev=" + part
		types, err := partsOf(c, conn, d.Node, out.Mapping)
		if err != nil {
			c.Log.Error("cannot read what a card can split into", "connection", conn.ID, "card", d.Key, "error", err)
			return out, errRefused
		}
		at := slices.IndexFunc(types, func(t map[string]any) bool { return t["type"] == part })
		if at < 0 {
			return out, errNoPart
		}
		if free, _ := loose.Numeric(types[at]["available"]); free <= 0 {
			return out, errNoPart
		}
	}
	if q35.MatchString(loose.Text(now["machine"])) {
		value += ",pcie=1"
	}
	if err := write(c, conn, d.Node, vmid, out.Slot, value, now); err != nil {
		return out, err
	}
	out.Pending = runs(c, conn, d.Node, vmid)
	return out, nil
}

var q35 = regexp.MustCompile(`(^|[,=])(pc-)?q35`)

var errByAddress = errors.New("the card is given by its address")

// take removes a card that a mapping names. Only root may remove one given by
// its address. pending means that the guest keeps it until it stops.
func take(c *api.Call, conn proxmox.Connection, node, vmid, slot string, now map[string]any) (pending bool, err error) {
	if !mapped(now[slot]) {
		return false, errByAddress
	}
	if err := write(c, conn, node, vmid, "delete", slot, now); err != nil {
		return false, err
	}
	return runs(c, conn, node, vmid), nil
}

var namesMapping = regexp.MustCompile(`(^|,)mapping=`)

func mapped(v any) bool { return namesMapping.MatchString(loose.Text(v)) }

// write changes one line. The digest makes Proxmox refuse when the
// configuration has changed since it was read.
func write(c *api.Call, conn proxmox.Connection, node, vmid, key, value string, now map[string]any) error {
	form := proxmox.Form{{key, value}}
	if digest := loose.Text(now["digest"]); digest != "" {
		form.Add("digest", digest)
	}
	if _, _, err := c.Proxmox.WriteGuestConfig(c.Context(), conn, "qemu", node, vmid, form); err != nil {
		c.Log.Error("cannot change the cards of a guest", "connection", conn.ID, "vmid", vmid, "error", err)
		return errRefused
	}
	return nil
}

func runs(c *api.Call, conn proxmox.Connection, node, vmid string) bool {
	now, err := proxmox.Get[map[string]any](c.Context(), c.Proxmox, conn, guestPath(node, vmid, "/status/current"))
	return err == nil && now["status"] == "running"
}

var (
	notInName = regexp.MustCompile(`[^a-z0-9-]+`)
	notHex    = regexp.MustCompile(`[^0-9a-f]+`)
	domain    = regexp.MustCompile(`(?i)^[0-9a-f]{4}:`)
)

// mappingName is the name of the mapping made for a card: gpu-node-bus-device.
func mappingName(d *Card) string {
	name := "gpu-" + notInName.ReplaceAllString(strings.ToLower(d.Node), "-") + "-" + notHex.ReplaceAllString(strings.ToLower(domain.ReplaceAllString(d.Slot, "")), "-")
	return strings.TrimRight(name[:min(len(name), 64)], "-")
}

// mapWhole returns nil when Proxmox does not say what the card is.
func mapWhole(d *Card) (proxmox.Form, string) {
	vendor, device := bareHex(orElse(d.Vendor, "")), bareHex(orElse(d.Device, ""))
	if vendor == "" || device == "" {
		return nil, ""
	}
	entry, name := "node="+d.Node+",path="+d.Slot+",id="+vendor+":"+device, mappingName(d)
	if d.Group != nil {
		entry += ",iommugroup=" + strconv.Itoa(*d.Group)
	}
	return proxmox.Form{{"id", name}, {"map", entry}, {"description", strings.TrimSpace("ProxCenter GPU " + orElse(d.Name, ""))}}, name
}

// mapParts makes an entry for each virtual function. Proxmox does not start a
// guest on one that lacks the subsystem or the group.
func mapParts(d *Card) (proxmox.Form, string) {
	vendor, device := bareHex(orElse(d.Vendor, "")), bareHex(orElse(d.Device, ""))
	if vendor == "" || device == "" || !d.Splits() {
		return nil, ""
	}
	name := mappingName(d)
	name = name[:min(len(name), 59)] + "-vgpu"
	form := proxmox.Form{{"id", name}, {"mdev", "1"}, {"description", strings.TrimSpace("ProxCenter vGPU " + orElse(d.Name, ""))}}
	for i, path := range d.Split.Functions {
		entry := "node=" + d.Node + ",path=" + path + ",id=" + vendor + ":" + device
		if s := d.Split.Subsystem; s != nil && *s != nil {
			entry += ",subsystem-id=" + **s
		}
		if g := d.Split.Groups[i]; g != nil {
			entry += ",iommugroup=" + strconv.Itoa(*g)
		}
		form.Add("map", entry)
	}
	return form, name
}

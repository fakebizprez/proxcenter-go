package gpu

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// A pciEntry is one PCI function of a node.
type pciEntry struct {
	ID              any `json:"id"`
	Class           any `json:"class"`
	Vendor          any `json:"vendor"`
	Device          any `json:"device"`
	VendorName      any `json:"vendor_name"`
	DeviceName      any `json:"device_name"`
	SubsystemVendor any `json:"subsystem_vendor"`
	SubsystemDevice any `json:"subsystem_device"`
	SubVendorName   any `json:"subsystem_vendor_name"`
	SubDeviceName   any `json:"subsystem_device_name"`
	Group           any `json:"iommugroup"`
	Mdev            any `json:"mdev"`
	Parent          any `json:"physfn"` // of a virtual function
}

func (e pciEntry) group() *int {
	if n, ok := e.Group.(float64); ok && n >= 0 {
		g := int(n)
		return &g
	}
	return nil
}

// Card is a display controller of a node: a graphics card, or a chip that only
// shows the console.
type Card struct {
	Key           string   `json:"key"` // "connection:node:slot"
	Connection    string   `json:"connId"`
	Node          string   `json:"node"`
	ID            string   `json:"id"` // of its first function that shows a picture
	Slot          string   `json:"slot"`
	Functions     []string `json:"functions"`
	Displays      []string `json:"displayFunctions"`
	Vendor        *string  `json:"vendorId"`
	Device        *string  `json:"deviceId"`
	VendorName    *string  `json:"vendorName"`
	Name          *string  `json:"deviceName"`
	SubsystemName *string  `json:"subsystemName"`
	Class         string   `json:"classCode"`
	Group         *int     `json:"iommuGroup"`
	Isolated      bool     `json:"iommuIsolated"`
	Mdev          bool     `json:"mdev"`
	Split         *Split   `json:"vgpu"`
	Kind          string   `json:"kind"` // gpu or console
	Console       *string  `json:"consoleReason"`
	Mappings      []string `json:"mappings"`
	SplitMappings []string `json:"vgpuMappings,omitempty"` // those that hand out parts
}

// Split says how a card is shared between guests: "sriov" with virtual functions
// or "mdev" by the card itself.
type Split struct {
	Mode      string   `json:"mode"`
	Functions []string `json:"virtualFunctions"`
	Groups    []*int   `json:"iommuGroups,omitempty"`
	// Subsystem of the virtual functions, which their mapping needs. Only sriov
	// has the field, and there it can be null.
	Subsystem **string `json:"subsystemId,omitempty"`
}

// IsGPU is false for a chip that only shows the console.
func (d *Card) IsGPU() bool { return d.Kind == "gpu" }

// Splits reports whether the card is handed out in parts and never whole.
func (d *Card) Splits() bool { return d.Split != nil && d.Split.Mode == "sriov" }

// Model names the model of the card, such as "0x10de:0x2204".
func (d *Card) Model() string {
	return strings.ToLower(orElse(d.Vendor, "?") + ":" + orElse(d.Device, "?"))
}

// Title is the name of the model as Proxmox knows it.
func (d *Card) Title() string { return orElse(d.Name, "") }

func orElse(s *string, other string) string {
	if s == nil {
		return other
	}
	return *s
}

func text(v any) *string {
	if s := loose.Text(v); s != "" {
		return &s
	}
	return nil
}

// function is a PCI address, such as 0000:01:00.0. Without a number at the end
// it means the whole card.
type function struct{ slot, number string }

var pciAddress = regexp.MustCompile(`(?i)^(?:([0-9a-f]{4}):)?([0-9a-f]{2}):([0-9a-f]{2})(?:\.([0-7]))?$`)

func parseFunction(v any) (function, bool) {
	m := pciAddress.FindStringSubmatch(strings.TrimSpace(loose.Text(v)))
	if m == nil {
		return function{}, false
	}
	return function{strings.ToLower(cmp.Or(m[1], "0000") + ":" + m[2] + ":" + m[3]), m[4]}, true
}

func (f function) String() string { return f.slot + "." + cmp.Or(f.number, "0") }

// on reports whether an address names a card or a part of it.
func (f function) on(d *Card) bool {
	if d.Split != nil {
		if f.number != "" && slices.Contains(d.Split.Functions, f.String()) ||
			f.number == "" && slices.ContainsFunc(d.Split.Functions, func(v string) bool { return strings.HasPrefix(v, f.slot+".") }) {
			return true
		}
	}
	return f.slot == d.Slot && (f.number == "" || slices.Contains(d.Displays, f.String()))
}

func functions(list string) []function {
	var out []function
	for _, s := range strings.Split(list, ";") {
		if f, ok := parseFunction(s); ok {
			out = append(out, f)
		}
	}
	return out
}

func shows(class any) bool {
	s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(loose.Text(class))), "0x")
	return strings.HasPrefix(s, "0300") || strings.HasPrefix(s, "0302") || strings.HasPrefix(s, "0380")
}

// consoleVendors make chips that only show the console of a server or of a
// virtual machine.
var consoleVendors = []string{"0x1a03", "0x102b", "0x1234", "0x1b36", "0x1af4", "0x15ad", "0x1013", "0x80ee"}

const huaweiConsole = "0x19e5:0x1711"

// vendorNames are for a node that knows no name.
var vendorNames = map[string]string{
	"0x10de": "NVIDIA Corporation", "0x1002": "Advanced Micro Devices, Inc. [AMD/ATI]", "0x8086": "Intel Corporation",
	"0x1a03": "ASPEED Technology, Inc.", "0x102b": "Matrox Electronics Systems Ltd.", "0x1234": "QEMU/Bochs",
	"0x1b36": "Red Hat, Inc.", "0x1af4": "Red Hat, Inc. (VirtIO)", "0x15ad": "VMware", "0x1013": "Cirrus Logic",
	"0x80ee": "VirtualBox", "0x19e5": "Huawei Technologies Co., Ltd.",
}

// consoleReason says why a chip only shows the console, or "" for a card.
func consoleReason(e pciEntry) string {
	vendor, device := strings.ToLower(loose.Text(e.Vendor)), strings.ToLower(loose.Text(e.Device))
	switch {
	case slices.Contains(consoleVendors, vendor), vendor+":"+device == huaweiConsole:
		return "vendor"
	case strings.TrimSpace(loose.Text(e.VendorName)) == "" && e.group() == nil:
		return "emulated"
	}
	return ""
}

var fourHex = regexp.MustCompile(`^[0-9a-f]{4}$`)

func bareHex(v any) string { return strings.TrimPrefix(strings.ToLower(loose.Text(v)), "0x") }

func subsystemOf(e pciEntry) *string {
	vendor, device := bareHex(e.SubsystemVendor), bareHex(e.SubsystemDevice)
	if !fourHex.MatchString(vendor) || !fourHex.MatchString(device) {
		return nil
	}
	id := vendor + ":" + device
	return &id
}

func flag(v any) bool { n, _ := loose.Numeric(v); return v == true || n == 1 }

// cardsOf finds the display controllers among the PCI functions of a node. The
// virtual functions of a card belong to it.
func cardsOf(connection, node string, entries []pciEntry, mappings []Mapping) []Card {
	slots, parts, slotsOfGroup := map[string][]pciEntry{}, map[string][]pciEntry{}, map[int]map[string]bool{}
	for _, e := range entries {
		f, ok := parseFunction(e.ID)
		if !ok {
			continue
		}
		if parent, ok := parseFunction(e.Parent); ok && shows(e.Class) {
			parts[parent.String()] = append(parts[parent.String()], e)
			continue
		}
		slots[f.slot] = append(slots[f.slot], e)
		if g := e.group(); g != nil {
			if slotsOfGroup[*g] == nil {
				slotsOfGroup[*g] = map[string]bool{}
			}
			slotsOfGroup[*g][f.slot] = true
		}
	}
	address := func(e pciEntry) string { f, _ := parseFunction(e.ID); return f.String() }
	byAddress := func(a, b pciEntry) int { return cmp.Compare(address(a), address(b)) }
	var out []Card
	for slot, all := range slots {
		slices.SortStableFunc(all, byAddress)
		var displays []pciEntry
		for _, e := range all {
			if shows(e.Class) {
				displays = append(displays, e)
			}
		}
		if len(displays) == 0 {
			continue
		}
		first := displays[0]
		d := Card{
			Key: connection + ":" + node + ":" + slot, Connection: connection, Node: node, ID: address(first), Slot: slot,
			VendorName: text(first.VendorName), Name: text(first.DeviceName), Class: loose.Text(first.Class),
			Group: first.group(), Kind: "gpu", Mappings: []string{},
		}
		if first.Vendor != nil {
			v := loose.Text(first.Vendor)
			d.Vendor = &v
		}
		if first.Device != nil {
			v := loose.Text(first.Device)
			d.Device = &v
		}
		if d.VendorName == nil {
			d.VendorName = text(vendorNames[strings.ToLower(orElse(d.Vendor, ""))])
		}
		if d.Name == nil && d.Model() == "0x1234:0x1111" {
			d.Name = text("Standard VGA (emulated)")
		}
		d.SubsystemName = text(strings.TrimSpace(loose.Text(first.SubVendorName) + " " + loose.Text(first.SubDeviceName)))
		d.Isolated = d.Group != nil && len(slotsOfGroup[*d.Group]) <= 1
		if why := consoleReason(first); why != "" {
			d.Kind, d.Console = "console", &why
		}
		for _, e := range all {
			d.Functions = append(d.Functions, address(e))
		}
		own := false
		for _, e := range displays {
			d.Displays = append(d.Displays, address(e))
			own = own || flag(e.Mdev)
		}
		d.Mdev = own
		if virtual := parts[d.ID]; len(virtual) > 0 {
			subsystem := subsystemOf(virtual[0])
			d.Split = &Split{Mode: "sriov", Subsystem: &subsystem}
			slices.SortStableFunc(virtual, byAddress)
			for _, e := range virtual {
				d.Split.Functions, d.Split.Groups = append(d.Split.Functions, address(e)), append(d.Split.Groups, e.group())
				d.Mdev = d.Mdev || flag(e.Mdev)
			}
		} else if own {
			d.Split = &Split{Mode: "mdev", Functions: []string{}}
		}
		for _, m := range mappings {
			if m.covers(&d) {
				d.Mappings = append(d.Mappings, m.ID)
				if m.split {
					d.SplitMappings = append(d.SplitMappings, m.ID)
				}
			}
		}
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b Card) int { return cmp.Compare(a.Slot, b.Slot) })
	return out
}

// options reads "host=01:00,pcie=1". A value without a name goes under "".
func options(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			name, value = "", part
			if out[""] != "" {
				continue
			}
		}
		out[strings.TrimSpace(name)] = strings.TrimSpace(value)
	}
	return out
}

// Mapping is a name the cluster has for devices on several nodes. Each choice
// is one card, or the parts of one.
type Mapping struct {
	ID      string
	split   bool // hands out parts of a card
	choices []choice
}

type choice struct {
	node      string
	functions []function
}

func (m Mapping) covers(d *Card) bool {
	return slices.ContainsFunc(m.choices, func(c choice) bool {
		return c.node == d.Node && slices.ContainsFunc(c.functions, func(f function) bool { return f.on(d) })
	})
}

// Mappings reads the answer of /cluster/mapping/pci.
func Mappings(raw json.RawMessage) []Mapping {
	var list []any
	_ = json.Unmarshal(raw, &list)
	var out []Mapping
	for _, item := range list {
		o, _ := item.(map[string]any)
		id, _ := o["id"].(string)
		if id == "" {
			continue
		}
		m := Mapping{ID: id, split: flag(o["mdev"])}
		entries, _ := o["map"].([]any)
		for _, e := range entries {
			var node, path string
			switch e := e.(type) {
			case string:
				p := options(e)
				node, path = p["node"], p["path"]
			case map[string]any:
				node, path = loose.Object(e).String("node"), loose.Object(e).String("path")
			}
			if f := functions(path); node != "" && len(f) > 0 {
				m.choices = append(m.choices, choice{node, f})
			}
		}
		out = append(out, m)
	}
	return out
}

// Held is a card that the configuration of a guest names.
type Held struct {
	Card     *Card
	VMID     string
	Name     string
	Status   string
	Template bool
	Pool     *string
	Tags     []string
	Slot     string // hostpci0
	Mapping  *string
	Mapped   bool    // named by a mapping, not by its address
	Mdev     *string // the kind of part the guest has
	Pooled   bool    // the mapping has several cards, so which one it gets is a guess
	Uptime   *float64
	UUID     *string
	Leaving  bool // taken away, but the guest has it until it stops
}

type guest struct {
	vmid, node, name, status string
	template                 bool
	pool                     *string
	tags                     []string
	uptime                   *float64
	config                   config
}

// config is the configuration a guest will have after its next start, except
// that a card that will be taken away still counts, because the guest has it.
type config struct {
	values  map[string]any
	leaving map[string]bool
}

var (
	hostpci = regexp.MustCompile(`^hostpci(\d+)$`)
	uuid    = regexp.MustCompile(`(?i)^[0-9a-f-]{36}$`)
)

// ref is what a hostpci line of a configuration names.
type ref struct {
	slot      string
	functions []function
	mapping   string
	mdev      string
}

// refs returns the hostpci lines of a configuration in their order.
func refs(config map[string]any) []ref {
	var out []ref
	for key, v := range config {
		value, isText := v.(string)
		if !hostpci.MatchString(key) || !isText {
			continue
		}
		o := options(value)
		host, named := o["host"]
		if !named {
			host = o[""]
		}
		out = append(out, ref{key, functions(host), o["mapping"], o["mdev"]})
	}
	slices.SortFunc(out, func(a, b ref) int { return cmp.Compare(number(a.slot[7:]), number(b.slot[7:])) })
	return out
}

func number(s string) float64 { n, _ := loose.Numeric(s); return n }

// allocations finds which cards guests have. A mapping can offer several cards,
// so a running guest is taken to have the first one that is free.
func allocations(cards []Card, mappings []Mapping, guests []guest) []Held {
	slices.SortStableFunc(guests, func(a, b guest) int {
		if x, y := a.status == "running", b.status == "running"; x != y {
			if x {
				return -1
			}
			return 1
		}
		return cmp.Compare(number(a.vmid), number(b.vmid))
	})
	matching := func(node string, list []function) []*Card {
		var out []*Card
		for i := range cards {
			if d := &cards[i]; d.Node == node && slices.ContainsFunc(list, func(f function) bool { return f.on(d) }) {
				out = append(out, d)
			}
		}
		return out
	}
	taken := map[*Card]bool{}
	var out []Held
	for _, g := range guests {
		for _, r := range refs(g.config.values) {
			base := Held{VMID: g.vmid, Name: g.name, Status: g.status, Template: g.template, Pool: g.pool, Tags: g.tags, Slot: r.slot, Mdev: text(r.mdev), Mapping: text(r.mapping), Leaving: g.config.leaving[r.slot]}
			if g.status == "running" && g.uptime != nil && *g.uptime != 0 {
				base.Uptime = g.uptime
			}
			if smbios, _ := g.config.values["smbios1"].(string); uuid.MatchString(options(smbios)["uuid"]) {
				base.UUID = text(strings.ToLower(options(smbios)["uuid"]))
			}
			var has []*Card
			if len(r.functions) > 0 {
				// In the order of the addresses.
				for _, f := range r.functions {
					for _, d := range matching(g.node, []function{f}) {
						if !slices.Contains(has, d) {
							has = append(has, d)
						}
					}
				}
			} else if r.mapping != "" {
				base.Mapped = true
				var free []*Card
				at := slices.IndexFunc(mappings, func(m Mapping) bool { return m.ID == r.mapping })
				if at < 0 {
					continue
				}
				for _, c := range mappings[at].choices {
					if c.node != g.node {
						continue
					}
					found := matching(g.node, c.functions)
					if len(found) == 0 {
						continue
					}
					if has == nil {
						has = found
					} else if !slices.Equal(has, found) {
						base.Pooled = true
					}
					if free == nil && !slices.ContainsFunc(found, func(d *Card) bool { return taken[d] }) {
						free = found
					}
				}
				if free != nil && r.mdev == "" {
					has = free
				}
			}
			for _, d := range has {
				taken[d] = true
				h := base
				h.Card = d
				out = append(out, h)
			}
		}
	}
	return out
}

// Inventory is the cards of a cluster and the guests that have them, with what
// could not be read.
type Inventory struct {
	Connection, Name string
	// Failed, Unmapped and Partial say why nodes, mappings and guests are
	// missing.
	Failed, Unmapped, Partial *string
	Nodes                     []NodeState
	Cards                     []Card
	Held                      []Held
	Read                      time.Time
}

// NodeState says whether the cards of a node are known.
type NodeState struct {
	Node   string  `json:"node"`
	Online bool    `json:"online"`
	Error  *string `json:"error"`
}

// Known reports whether the cards of a node were read.
func (i *Inventory) Known(node string) bool {
	return slices.ContainsFunc(i.Nodes, func(n NodeState) bool { return n.Node == node && n.Online && n.Error == nil })
}

// CardsKnown reports whether the cards of every node and their mappings were
// read.
func (i *Inventory) CardsKnown() bool {
	return i.Failed == nil && i.Unmapped == nil && !slices.ContainsFunc(i.Nodes, func(n NodeState) bool { return !i.Known(n.Node) })
}

// Complete reports whether everything was read, guests included. Whatever is
// missing may have a card.
func (i *Inventory) Complete() bool { return i.CardsKnown() && i.Partial == nil }

func (i *Inventory) card(key string) *Card {
	for n := range i.Cards {
		if i.Cards[n].Key == key {
			return &i.Cards[n]
		}
	}
	return nil
}

func problem(err error) *string { s := err.Error(); return &s }

// Read reads the cards of a cluster and which guests have them.
func Read(ctx context.Context, k *api.Kit, conn proxmox.Connection) *Inventory {
	out := &Inventory{Connection: conn.ID, Name: conn.Name, Nodes: []NodeState{}, Read: time.Now()}
	nodes, err := proxmox.Get[[]struct{ Node, Status string }](ctx, k.Proxmox, conn, "/nodes")
	if err != nil {
		out.Failed = problem(err)
		return out
	}
	raw, err := k.Proxmox.PVE(ctx, conn, proxmox.Request{Path: "/cluster/mapping/pci"})
	if err != nil {
		out.Unmapped = problem(err)
	}
	mappings := Mappings(raw)
	for _, n := range nodes {
		if n.Node != "" {
			out.Nodes = append(out.Nodes, NodeState{Node: n.Node, Online: n.Status == "online"})
		}
	}
	slices.SortStableFunc(out.Nodes, func(a, b NodeState) int { return loose.Compare(a.Node, b.Node) })
	perNode := make([][]Card, len(out.Nodes))
	Each(len(out.Nodes), func(i int) {
		n := &out.Nodes[i]
		if !n.Online {
			return
		}
		entries, err := proxmox.Get[[]pciEntry](ctx, k.Proxmox, conn, "/nodes/"+proxmox.Escape(n.Node)+"/hardware/pci")
		if err != nil {
			n.Error = problem(err)
			return
		}
		perNode[i] = cardsOf(conn.ID, n.Node, entries, mappings)
	})
	out.Cards = slices.Concat(perNode...)
	hasCards := map[string]bool{}
	for i := range out.Cards {
		if out.Cards[i].IsGPU() {
			hasCards[out.Cards[i].Node] = true
		}
	}
	if len(hasCards) == 0 {
		return out
	}
	rows, err := proxmox.Get[[]map[string]any](ctx, k.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		out.Partial = problem(err)
		return out
	}
	var guests []guest
	for _, r := range rows {
		node := loose.Text(r["node"])
		if r["type"] != "qemu" || r["vmid"] == nil || !hasCards[node] {
			continue
		}
		vmid := loose.Text(r["vmid"])
		g := guest{vmid: vmid, node: node, name: cmp.Or(loose.Text(r["name"]), "VM "+vmid), status: cmp.Or(loose.Text(r["status"]), "unknown"), template: r["template"] == true || r["template"] == 1.0, pool: text(r["pool"]), tags: tagsOf(r["tags"])}
		if up, ok := loose.Numeric(r["uptime"]); ok {
			g.uptime = &up
		}
		guests = append(guests, g)
	}
	Each(len(guests), func(i int) { guests[i].config = readConfig(ctx, k, conn, guests[i].node, guests[i].vmid) })
	unread := 0
	for _, g := range guests {
		if g.config.values == nil {
			unread++
		}
	}
	if unread > 0 {
		out.Partial = text(fmt.Sprintf("%d guest config(s) unreadable", unread))
	}
	out.Held = allocations(out.Cards, mappings, guests)
	return out
}

var tagSplit = regexp.MustCompile(`[;,\s]+`)

func tagsOf(v any) []string {
	return slices.DeleteFunc(tagSplit.Split(loose.Text(v), -1), func(s string) bool { return s == "" })
}

func guestPath(node, vmid, rest string) string {
	return "/nodes/" + proxmox.Escape(node) + "/qemu/" + proxmox.Escape(vmid) + rest
}

// readConfig has no values when the guest cannot be read.
func readConfig(ctx context.Context, k *api.Kit, conn proxmox.Connection, node, vmid string) config {
	if rows, err := pendingRows(ctx, k, conn, node, vmid); err == nil {
		return afterStart(rows)
	}
	now, err := proxmox.Get[map[string]any](ctx, k.Proxmox, conn, guestPath(node, vmid, "/config"))
	if err != nil {
		k.Log.Warn("cannot read the configuration of a guest", "connection", conn.ID, "vmid", vmid, "error", err)
		return config{}
	}
	return config{values: now}
}

func pendingRows(ctx context.Context, k *api.Kit, conn proxmox.Connection, node, vmid string) ([]map[string]any, error) {
	rows, err := proxmox.Get[[]map[string]any](ctx, k.Proxmox, conn, guestPath(node, vmid, "/pending"))
	if err == nil && rows == nil {
		err = fmt.Errorf("the node returned no configuration for guest %s", vmid)
	}
	return rows, err
}

func afterStart(rows []map[string]any) config {
	out := config{map[string]any{}, map[string]bool{}}
	for _, r := range rows {
		key, _ := r["key"].(string)
		if key == "" {
			continue
		}
		value := r["value"]
		if goes(r) {
			if !hostpci.MatchString(key) || value == nil {
				continue
			}
			out.leaving[key] = true
		} else if r["pending"] != nil {
			value = r["pending"]
		}
		if value != nil {
			out.values[key] = value
		}
	}
	return out
}

// goes reports whether a line of /pending will be deleted.
func goes(row map[string]any) bool { n, _ := loose.Numeric(row["delete"]); return n > 0 }

// Each runs f for 0 to n-1, sixteen at a time.
func Each(n int, f func(int)) {
	var work sync.WaitGroup
	slots := make(chan struct{}, 16)
	for i := range n {
		slots <- struct{}{}
		work.Go(func() {
			defer func() { <-slots }()
			f(i)
		})
	}
	work.Wait()
}

func hostpciSlot(n int) string { return "hostpci" + strconv.Itoa(n) }

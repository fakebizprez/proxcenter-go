package vdcgpu

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// pciEntry is one PCI function of a node.
type pciEntry struct {
	ID         any `json:"id"`
	Class      any `json:"class"`
	Vendor     any `json:"vendor"`
	Device     any `json:"device"`
	VendorName any `json:"vendor_name"`
	DeviceName any `json:"device_name"`
	Group      any `json:"iommugroup"`
	Parent     any `json:"physfn"` // of a virtual function
}

// card is a graphics card of a node.
type card struct {
	node, slot string
	model      string // "0x10de:0x2204"
	name       string
	console    bool     // only shows the screen of the node
	displays   []string // its functions that show a picture
	virtual    []string // the functions it is split into
}

func (d card) key() string { return d.node + ":" + d.slot }

// allocation is a card a guest has.
type allocation struct {
	card     *card
	pool     string
	template bool
	virtual  bool // only a part of the card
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
func (f function) on(d *card) bool {
	if f.number != "" && slices.Contains(d.virtual, f.String()) ||
		f.number == "" && slices.ContainsFunc(d.virtual, func(v string) bool { return strings.HasPrefix(v, f.slot+".") }) {
		return true
	}
	return f.slot == d.slot && (f.number == "" || slices.Contains(d.displays, f.String()))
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

// Vendors whose chips only show the console of a server or a virtual machine:
// ASPEED, Matrox, QEMU, Red Hat, VirtIO, VMware, Cirrus Logic and VirtualBox.
var consoleVendors = []string{"0x1a03", "0x102b", "0x1234", "0x1b36", "0x1af4", "0x15ad", "0x1013", "0x80ee"}

const huaweiConsole = "0x19e5:0x1711"

func isConsole(e pciEntry) bool {
	vendor, device := strings.ToLower(loose.Text(e.Vendor)), strings.ToLower(loose.Text(e.Device))
	group, hasGroup := e.Group.(float64)
	return slices.Contains(consoleVendors, vendor) || vendor+":"+device == huaweiConsole ||
		strings.TrimSpace(loose.Text(e.VendorName)) == "" && (!hasGroup || group < 0)
}

// cardsOf finds the cards among the PCI functions of a node.
func cardsOf(node string, entries []pciEntry) []card {
	slots, parts := map[string][]pciEntry{}, map[string][]string{}
	for _, e := range entries {
		f, ok := parseFunction(e.ID)
		if !ok {
			continue
		}
		if parent, ok := parseFunction(e.Parent); ok && shows(e.Class) {
			parts[parent.String()] = append(parts[parent.String()], f.String())
			continue
		}
		slots[f.slot] = append(slots[f.slot], e)
	}
	var out []card
	for slot, list := range slots {
		number := func(e pciEntry) string { f, _ := parseFunction(e.ID); return f.String() }
		list = slices.DeleteFunc(list, func(e pciEntry) bool { return !shows(e.Class) })
		if len(list) == 0 {
			continue
		}
		slices.SortStableFunc(list, func(a, b pciEntry) int { return cmp.Compare(number(a), number(b)) })
		or := func(v any) string {
			if v == nil {
				return "?"
			}
			return loose.Text(v)
		}
		first := list[0]
		d := card{node: node, slot: slot, model: strings.ToLower(or(first.Vendor) + ":" + or(first.Device)), name: loose.Text(first.DeviceName), console: isConsole(first), virtual: parts[number(first)]}
		if d.name == "" && d.model == "0x1234:0x1111" {
			d.name = "Standard VGA (emulated)"
		}
		for _, e := range list {
			d.displays = append(d.displays, number(e))
		}
		slices.Sort(d.virtual)
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b card) int { return cmp.Compare(a.slot, b.slot) })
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

// mapping is a name the cluster has for cards on several nodes. Each choice is
// one card, or the parts of one.
type mapping struct{ choices []choice }

type choice struct {
	node      string
	functions []function
}

func parseMappings(raw json.RawMessage) map[string]mapping {
	var list []any
	_ = json.Unmarshal(raw, &list)
	out := map[string]mapping{}
	for _, item := range list {
		o, _ := item.(map[string]any)
		id, _ := o["id"].(string)
		if id == "" {
			continue
		}
		m := mapping{}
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
		out[id] = m
	}
	return out
}

type guest struct {
	vmid, node, pool  string
	running, template bool
	config            map[string]any
}

var hostpci = regexp.MustCompile(`^hostpci(\d+)$`)

// allocations finds which cards guests have. A mapping can offer several cards,
// so a running guest is taken to have the first one that is free.
func allocations(cards []card, mappings map[string]mapping, guests []guest) []allocation {
	slices.SortStableFunc(guests, func(a, b guest) int {
		if a.running != b.running {
			if a.running {
				return -1
			}
			return 1
		}
		return cmp.Compare(number(a.vmid), number(b.vmid))
	})
	matching := func(node string, list []function) []*card {
		var out []*card
		for i := range cards {
			if d := &cards[i]; d.node == node && slices.ContainsFunc(list, func(f function) bool { return f.on(d) }) {
				out = append(out, d)
			}
		}
		return out
	}
	taken := map[*card]bool{}
	var out []allocation
	for _, g := range guests {
		var slots []int
		for key, v := range g.config {
			if m := hostpci.FindStringSubmatch(key); m != nil {
				if _, isText := v.(string); isText {
					n, _ := strconv.Atoi(m[1])
					slots = append(slots, n)
				}
			}
		}
		slices.Sort(slots)
		for _, n := range slots {
			o := options(loose.Text(g.config["hostpci"+strconv.Itoa(n)]))
			host, named := o["host"]
			if !named {
				host = o[""]
			}
			virtual := o["mdev"] != ""
			var has []*card
			if at := functions(host); len(at) > 0 {
				has = matching(g.node, at)
			} else {
				var free []*card
				for _, c := range mappings[o["mapping"]].choices {
					if c.node != g.node {
						continue
					}
					found := matching(g.node, c.functions)
					if len(found) == 0 {
						continue
					}
					if has == nil {
						has = found
					}
					if free == nil && !slices.ContainsFunc(found, func(d *card) bool { return taken[d] }) {
						free = found
					}
				}
				if free != nil && !virtual {
					has = free
				}
			}
			for _, d := range has {
				taken[d] = true
				out = append(out, allocation{d, g.pool, g.template, virtual})
			}
		}
	}
	return out
}

// inventory reads the cards of a cluster and the guests that have them. What
// cannot be read is missing, as in Node.
func inventory(c *api.Call, conn proxmox.Connection) ([]card, []allocation) {
	ctx := c.Context()
	missing := func(what string, err error) {
		c.Log.Warn("cannot read the cards of a cluster", "connection", conn.ID, "what", what, "error", err)
	}
	nodes, err := proxmox.Get[[]struct{ Node, Status string }](ctx, c.Proxmox, conn, "/nodes")
	if err != nil {
		missing("nodes", err)
		return nil, nil
	}
	raw, err := c.Proxmox.PVE(ctx, conn, proxmox.Request{Path: "/cluster/mapping/pci"})
	if err != nil {
		missing("mappings", err)
	}
	slices.SortFunc(nodes, func(a, b struct{ Node, Status string }) int { return loose.Compare(a.Node, b.Node) })
	perNode := make([][]card, len(nodes))
	each(len(nodes), func(i int) {
		if nodes[i].Status != "online" || nodes[i].Node == "" {
			return
		}
		entries, err := proxmox.Get[[]pciEntry](ctx, c.Proxmox, conn, "/nodes/"+proxmox.Escape(nodes[i].Node)+"/hardware/pci")
		if err != nil {
			missing("node "+nodes[i].Node, err)
		}
		perNode[i] = cardsOf(nodes[i].Node, entries)
	})
	cards := slices.Concat(perNode...)
	hasCards := map[string]bool{}
	for _, d := range cards {
		if !d.console {
			hasCards[d.node] = true
		}
	}
	if len(hasCards) == 0 {
		return cards, nil
	}
	rows, err := proxmox.Get[[]struct{ Type, VMID, Node, Pool, Status, Template any }](ctx, c.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		missing("guests", err)
		return cards, nil
	}
	var guests []guest
	for _, r := range rows {
		if node := loose.Text(r.Node); r.Type == "qemu" && r.VMID != nil && hasCards[node] {
			guests = append(guests, guest{vmid: loose.Text(r.VMID), node: node, pool: loose.Text(r.Pool), running: r.Status == "running", template: r.Template == true || r.Template == 1.0})
		}
	}
	each(len(guests), func(i int) { guests[i].config = config(c, conn, guests[i]) })
	return cards, allocations(cards, parseMappings(raw), guests)
}

// config returns the configuration a guest will have after its next start. A
// card that will be taken away still counts, because the guest has it now.
func config(c *api.Call, conn proxmox.Connection, g guest) map[string]any {
	path := "/nodes/" + proxmox.Escape(g.node) + "/qemu/" + proxmox.Escape(g.vmid)
	rows, err := proxmox.Get[[]map[string]any](c.Context(), c.Proxmox, conn, path+"/pending")
	if err == nil && rows != nil {
		return afterStart(rows)
	}
	now, err := proxmox.Get[map[string]any](c.Context(), c.Proxmox, conn, path+"/config")
	if err != nil {
		c.Log.Warn("cannot read the configuration of a guest", "connection", conn.ID, "vmid", g.vmid, "error", err)
	}
	return now
}

func afterStart(rows []map[string]any) map[string]any {
	out := map[string]any{}
	for _, r := range rows {
		key, _ := r["key"].(string)
		if key == "" {
			continue
		}
		value := r["value"]
		if deleted, _ := loose.Numeric(r["delete"]); deleted > 0 {
			if !hostpci.MatchString(key) {
				continue
			}
		} else if r["pending"] != nil {
			value = r["pending"]
		}
		if value != nil {
			out[key] = value
		}
	}
	return out
}

// each runs f for 0 to n-1, sixteen at a time.
func each(n int, f func(int)) {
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

// offer is a model a vDC can get, with the cards that nobody has now.
type offer struct {
	Kind    string `json:"kind"`
	Model   string `json:"modelKey"`
	Name    string `json:"modelName"`
	Profile string `json:"profileName"`
	Memory  *int   `json:"fbMemory"`
	Free    int    `json:"freeNow"`
}

func offers(cards []card, held []allocation) []offer {
	out := []offer{}
	for i := range cards {
		d := &cards[i]
		if d.console || len(d.virtual) > 0 {
			continue
		}
		at := slices.IndexFunc(out, func(o offer) bool { return o.Model == d.model })
		if at < 0 {
			at = len(out)
			out = append(out, offer{Kind: "whole", Model: d.model, Name: d.name})
		}
		if !slices.ContainsFunc(held, func(a allocation) bool { return a.card == d }) {
			out[at].Free++
		}
	}
	return out
}

// capacity is what a cluster has of a model. Partial means that the memory of
// some card is not known.
type capacity struct {
	Model   string `json:"modelKey"`
	Name    string `json:"modelName"`
	Memory  int    `json:"fbTotal"`
	Whole   int    `json:"wholeCards"`
	Partial bool   `json:"partial"`
}

func capacities(cards []card) []capacity {
	out := []capacity{}
	for _, split := range []bool{true, false} {
		for _, d := range cards {
			if d.console || len(d.virtual) > 0 != split {
				continue
			}
			at := slices.IndexFunc(out, func(c capacity) bool { return c.Model == d.model })
			if at < 0 {
				at = len(out)
				out = append(out, capacity{Model: d.model, Name: d.name})
			}
			if split {
				out[at].Partial = true
			} else {
				out[at].Whole++
			}
		}
	}
	return out
}

// heldBy counts the cards of an entry that guests of a pool have. The profile
// of a virtual card has no name here, so those match no entry.
func heldBy(e entry, pool string, held []allocation) (n int) {
	for _, a := range held {
		if e.Kind == "whole" && !a.virtual && !a.template && !a.card.console && a.card.model == e.Model && a.pool == pool {
			n++
		}
	}
	return n
}

package assistant

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

var (
	diskKey    = regexp.MustCompile(`^(?:scsi|virtio|ide|sata|efidisk|tpmstate)\d+$|^rootfs$|^mp\d+$`)
	netKey     = regexp.MustCompile(`^net\d+$`)
	cdrom      = regexp.MustCompile(`\bmedia=cdrom\b`)
	sizeForm   = regexp.MustCompile(`(?i)\bsize=(\d+(?:\.\d+)?)([KMGT])`)
	tagForm    = regexp.MustCompile(`\btag=(\d+)`)
	mtuForm    = regexp.MustCompile(`\bmtu=(\d+)`)
	agentForm  = regexp.MustCompile(`(?:^|,)enabled=([01])`)
	inGB       = map[string]float64{"K": 1.0 / (1 << 20), "M": 1.0 / 1024, "G": 1, "T": 1024}
	cardModels = []string{"virtio", "e1000", "e1000-82540em", "e1000-82544gc", "e1000-82545em", "rtl8139", "vmxnet3"}
	// notDisks are file systems that hold no data of their own.
	notDisks = []string{"tmpfs", "devtmpfs", "overlay", "squashfs", "iso9660", "ramfs", "proc", "sysfs", "devfs", "autofs", "nsfs", "tracefs", "debugfs", "mqueue", "hugetlbfs",
		"pstore", "bpf", "securityfs", "configfs"}
)

// configText is the text of a value in a configuration, left out when there is
// none.
func configText(v any) any { return unless(strings.TrimSpace(loose.Text(v))) }

func configNumber(r row, name string) *float64 {
	if r[name] == nil || r[name] == "" {
		return nil
	}
	return num(r, name)
}

func digits(re *regexp.Regexp, s string) any {
	m := re.FindStringSubmatch(s)
	if m == nil {
		return missing{}
	}
	n, err := strconv.ParseFloat(m[1], 64)
	return when(err == nil, n)
}

// disks lists the disks of a guest, and what they add up to.
func disks(config row) (all []object, total float64) {
	all = []object{}
	for _, key := range inOrderOfNames(config, diskKey) {
		raw, ok := config[key].(string)
		if !ok || cdrom.MatchString(raw) {
			continue
		}
		var size, on any = missing{}, missing{}
		if m := sizeForm.FindStringSubmatch(raw); m != nil {
			if n, err := strconv.ParseFloat(m[1], 64); err == nil {
				n = fixed(n*inGB[strings.ToUpper(m[2])], 2)
				size, total = n, total+n
			}
		}
		volume, _, _ := strings.Cut(raw, ",")
		if storage, _, ok := strings.Cut(volume, ":"); ok && storage != "" {
			on = storage
		}
		all = append(all, o("key", key, "storage", on, "sizeGb", size, "raw", raw))
	}
	return all, fixed(total, 2)
}

func inOrderOfNames(config row, form *regexp.Regexp) []string {
	keys := keep(sorted(config), form.MatchString)
	slices.SortStableFunc(keys, loose.Compare)
	return keys
}

// nicsOf lists the network cards of a guest.
func nicsOf(config row) []object {
	all := []object{}
	for _, key := range inOrderOfNames(config, netKey) {
		raw, ok := config[key].(string)
		if !ok {
			continue
		}
		var model, name, bridge, fixedMAC, mac string
		for part := range strings.SplitSeq(raw, ",") {
			token, value, _ := strings.Cut(part, "=")
			token, value = strings.TrimSpace(token), strings.TrimSpace(value)
			switch {
			case slices.Contains(cardModels, strings.ToLower(token)):
				model = token
				if value != "" {
					fixedMAC = strings.ToUpper(value)
				}
			case token == "macaddr" || token == "hwaddr":
				mac = strings.ToUpper(value)
			case token == "bridge":
				bridge = value
			case token == "name":
				name = value
			}
		}
		if model == "" {
			model = name
		}
		if fixedMAC != "" {
			mac = fixedMAC
		}
		all = append(all, o("key", key, "model", unless(model), "mac", unless(mac), "bridge", unless(bridge), "vlanTag", digits(tagForm, raw), "mtu", digits(mtuForm, raw)))
	}
	return all
}

func agentOn(v any) bool {
	s := strings.TrimSpace(loose.Text(v))
	if m := agentForm.FindStringSubmatch(s); m != nil {
		return m[1] == "1"
	}
	on, _, _ := strings.Cut(s, ",")
	return strings.TrimSpace(on) == "1"
}

// consumed says how much of its disks a guest uses. Only the agent inside a
// virtual machine knows.
func (q *question) consumed(conn proxmox.Connection, g guest) object {
	no := func(reason string) object { return o("available", false, "reason", reason) }
	found := func(used, total float64, source string) object {
		return o("available", true, "usedGb", used, "totalGb", total, "usedPct", percent(used, total), "source", source)
	}
	if g.status != "running" {
		return no("guest-not-running")
	}
	if g.kind == "lxc" {
		if g.diskUsed == nil || g.diskTotal == nil || *g.diskUsed == 0 || *g.diskTotal == 0 {
			return no("no-data")
		}
		return found(*g.diskUsed, *g.diskTotal, "proxmox")
	}
	raw, err := q.Proxmox.PVE(q.Context(), conn, proxmox.Request{Path: g.path() + "/agent/get-fsinfo", Timeout: 5 * time.Second})
	if err != nil {
		return no("agent-unavailable")
	}
	var answer struct{ Result any }
	_ = json.Unmarshal(raw, &answer)
	seen := map[string]bool{}
	used, total := 0.0, 0.0
	for _, fs := range rowsOf(answer.Result) {
		kind := strings.ToLower(someText(fs["type"]))
		if slices.Contains(notDisks, kind) || strings.HasPrefix(kind, "fuse.") || strings.HasPrefix(kind, "cgroup") {
			continue
		}
		size, use := num(fs, "total-bytes"), num(fs, "used-bytes")
		if size == nil || *size <= 0 || use == nil || *use < 0 {
			continue
		}
		// The same disk can be mounted several times.
		if name := someText(fs["name"], fs["mountpoint"]); name != "" {
			if seen[name] {
				continue
			}
			seen[name] = true
		}
		used, total = used+*use, total+*size
	}
	if total <= 0 {
		return no("agent-unavailable")
	}
	return found(fixed(used/gib, 2), fixed(total/gib, 2), "guest-agent")
}

func getGuestHardware(q *question, a args) (*result, error) {
	g, err := q.seen.findGuest(a.text("guest"))
	if err != nil {
		return nil, err
	}
	conn, err := q.PVE(g.conn)
	if err != nil {
		return nil, err
	}
	v, err := q.now(conn, g.path()+"/config")
	if err != nil {
		return nil, err
	}
	config, ok := v.(row)
	if !ok {
		return nil, errors.New("Proxmox gave no configuration")
	}
	cores, sockets := configNumber(config, "cores"), first(1, configNumber(config, "sockets"))
	var cpus any = missing{}
	if cores != nil { // a container without this has no limit
		cpus = *cores * sockets
	}
	drives, size := disks(config)
	nics := nicsOf(config)
	space := q.consumed(conn, g)
	return answer(o("guest", o("name", g.name, "vmid", g.vmid, "type", g.label, "node", g.node, "cluster", g.cluster, "status", g.status, "template", g.template),
		"cpu", o("cores", maybe(cores), "sockets", sockets, "vcpus", cpus, "cpuType", configText(config["cpu"]), "numa", first(0, configNumber(config, "numa")) == 1),
		"memoryMb", maybe(configNumber(config, "memory")), "balloonMb", maybe(configNumber(config, "balloon")), "bios", configText(config["bios"]), "ostype", configText(config["ostype"]),
		"agentEnabled", agentOn(config["agent"]), "machine", configText(config["machine"]), "disks", drives, "provisionedDiskGb", size, "networkInterfaces", nics, "interfaceCount", len(nics),
		"consumedSpace", space, "note", when(space.get("available") != true,
			"Real consumed space is unavailable for this guest. Do NOT present provisionedDiskGb or the disk figures from the snapshot as consumption: they are the allocated size, and Proxmox reports 0 used for a VM without a guest agent."))), nil
}

// filled leaves out what is null.
func filled(x object) object { return keep(x, func(f field) bool { return f.value != nil }) }

// byKind counts rows by their type, in the order the types come.
func byKind(rows []row) object {
	out := object{}
	for _, r := range rows {
		kind := someText(r["type"])
		if kind == "" {
			kind = "unknown"
		}
		if i := slices.IndexFunc(out, func(f field) bool { return f.name == kind }); i >= 0 {
			out[i].value = out[i].value.(int) + 1
		} else {
			out = append(out, field{kind, 1})
		}
	}
	return out
}

func network(rows []row) object {
	describe := func(r row) object {
		tag := r["vlan-id"]
		if tag == nil {
			tag = r["vlan_id"]
		}
		return filled(o("iface", some(r["iface"]), "type", some(r["type"]), "active", r["active"] == 1.0 || r["active"] == true, "address", some(r["address"]), "cidr", some(r["cidr"]),
			"gateway", some(r["gateway"]), "bridgePorts", some(r["bridge_ports"]), "bondMode", some(r["bond_mode"]), "slaves", some(r["slaves"]), "vlanId", tag, "mtu", r["mtu"]))
	}
	// Who asks for the interfaces of a host means its cards.
	cards := keep(rows, func(r row) bool { return r["type"] == "eth" })
	others := keep(rows, func(r row) bool { return r["type"] != "eth" })
	return o("interfaceCount", len(cards), "softwareInterfaceCount", len(others), "interfaceCountByType", byKind(rows), "interfaces", list(cards, describe), "softwareInterfaces", list(others, describe))
}

func drives(rows []row) object {
	total := 0.0
	all := list(rows, func(r row) object {
		total += numberOr(r["size"], 0)
		var id any
		if r["osdid"] != nil && numberOr(r["osdid"], 0) != -1 { // -1 is no OSD
			id = numberOr(r["osdid"], 0)
		}
		return filled(o("devpath", some(r["devpath"]), "model", some(r["model"]), "vendor", some(r["vendor"]), "serial", some(r["serial"]), "sizeGb", gb(numberOr(r["size"], 0), 1), "type", some(r["type"]),
			"health", some(r["health"]), "wearout", r["wearout"], "used", some(r["used"]), "osdId", id, "rpm", r["rpm"]))
	})
	failing := keep(rows, func(r row) bool {
		health := lower(someText(r["health"]))
		return health != "" && health != "passed" && health != "ok" && health != "unknown"
	})
	return o("diskCount", len(rows), "diskCountByType", byKind(rows), "totalRawCapacityGb", gb(total, 1),
		"failingDisks", list(failing, func(r row) object {
			return o("devpath", some(r["devpath"]), "model", some(r["model"]), "health", some(r["health"]))
		}), "disks", all)
}

func getNodeHardware(q *question, a args) (*result, error) {
	c, h, err := q.seen.findHost(a.text("node"), a.text("cluster"))
	if err != nil {
		return nil, err
	}
	if err := q.needHost(h); err != nil {
		return nil, err
	}
	conn, err := q.PVE(c.id)
	if err != nil {
		return nil, err
	}
	// Each part needs the right of its own page, and may fail by itself.
	parts := []struct {
		path string
		may  bool
	}{{"/status", true}, {"/network", q.mayNode("node.network", h)}, {"/disks/list", q.Can("node.view", authz.Connection(c.id)) == nil}}
	answers, errs := make([]any, 3), make([]error, 3)
	var all sync.WaitGroup
	for i, p := range parts {
		if p.may {
			all.Go(func() { answers[i], errs[i] = q.now(conn, nodePath(h.name)+p.path) })
		}
	}
	all.Wait()
	without := func(i int) object {
		why := "Proxmox returned no data for this section."
		if !parts[i].may {
			why = "You do not have the permission to view this section of the host."
		} else if errs[i] != nil {
			why = head(reason(errs[i]), 200)
		}
		return o("available", false, "reason", why)
	}
	out := o("cluster", c.name, "node", h.name, "status", h.status)
	if r, _ := answers[0].(row); r != nil {
		cpu, memory, root := inner(r, "cpuinfo"), inner(r, "memory"), inner(r, "rootfs")
		sockets, cores := numberOr(cpu["sockets"], 0), numberOr(cpu["cores"], 0)
		threads := cores * sockets
		if threads == 0 {
			threads = numberOr(cpu["cpus"], 0)
		}
		or := func(n float64) any { return some(n) }
		var mhz, loads any
		if n, ok := number(some(cpu["mhz"])); ok {
			mhz = n
		}
		if l, ok := r["loadavg"].([]any); ok {
			loads = list(l, func(v any) any {
				if n, ok := number(v); ok {
					return n
				}
				return nil
			})
		}
		out = append(out, o("cpu", filled(o("model", some(cpu["model"]), "sockets", or(sockets), "cores", or(cores), "totalCores", or(threads), "mhz", mhz)),
			"memory", o("totalGb", gb(numberOr(memory["total"], 0), 1), "usedGb", gb(numberOr(memory["used"], 0), 1), "usedPct", max(0, percent(numberOr(memory["used"], 0), numberOr(memory["total"], 0)))),
			"rootfs", o("totalGb", gb(numberOr(root["total"], 0), 1), "usedGb", gb(numberOr(root["used"], 0), 1)),
			"kernel", some(r["kversion"]), "pveVersion", some(r["pveversion"]), "uptimeSeconds", or(numberOr(r["uptime"], 0)), "loadAverage", loads)...)
	} else {
		out = append(out, field{"system", without(0)})
	}
	section := func(name string, i int, show func([]row) object) {
		if l, ok := answers[i].([]any); ok {
			out = append(out, field{name, show(rowsOf(l))})
		} else {
			out = append(out, field{name, without(i)})
		}
	}
	section("network", 1, network)
	section("disks", 2, drives)
	return answer(out), nil
}

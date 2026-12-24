package moves

import (
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/provision"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// blocker is why a machine cannot move.
type blocker struct {
	Code    string   `json:"code"`
	Context object   `json:"context,omitempty"`
	Details []string `json:"details,omitempty"`
}

// diskGroup is the disks of a machine on one storage.
type diskGroup struct {
	Storage string   `json:"storage"`
	Disks   []string `json:"disks"`
	Size    float64  `json:"sizeMb"`
}

// cardGroup is the network cards of a machine on one network. A tag 0 stands
// for trunks.
type cardGroup struct {
	Bridge string   `json:"bridge"`
	Cards  []string `json:"nics"`
	Tags   []int    `json:"tags"`
}

// shape is what a move needs to know of a machine.
type shape struct {
	storages []diskGroup
	bridges  []cardGroup
	disk     float64
	vcpus    float64
	memory   float64
	model    *string
	blockers []blocker
	unsized  map[string]string // disks without a size, with their storage
}

var (
	dataDisk    = regexp.MustCompile(`^(?:scsi|virtio|ide|sata)[0-9]+$`)
	networkCard = regexp.MustCompile(`^net[0-9]+$`)
	hostDevice  = regexp.MustCompile(`^hostpci[0-9]+$`)
	usbDevice   = regexp.MustCompile(`^usb[0-9]+$`)
	usbOfHost   = regexp.MustCompile(`(?:^|,)host=`)
	speedLimit  = regexp.MustCompile(`^(?:iops|mbps)`)
)

func positive(v any, otherwise float64) float64 {
	if n, ok := loose.Numeric(v); ok && n > 0 {
		return math.Floor(n)
	}
	return otherwise
}

// option returns an option of a line such as "virtio=X,bridge=vmbr0".
func option(line, name string) (value string, ok bool) {
	for part := range strings.SplitSeq(line, ",") {
		if key, v, found := strings.Cut(part, "="); found && strings.TrimSpace(key) == name {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

func inspect(config object) shape {
	s := shape{storages: []diskGroup{}, bridges: []cardGroup{}, unsized: map[string]string{}}
	block := func(code, key string) {
		s.blockers = append(s.blockers, blocker{Code: code, Context: object{"key": key}})
	}
	for _, key := range slices.Sorted(maps.Keys(config)) {
		line := ""
		if config[key] != nil {
			line = loose.Text(config[key])
		}
		switch {
		case provision.IsDisk(key, "qemu"):
			s.addDisk(key, line, block)
		case networkCard.MatchString(key):
			s.addCard(key, line)
		case hostDevice.MatchString(key), usbDevice.MatchString(key) && usbOfHost.MatchString(line):
			block("PASSTHROUGH_DEVICE", key)
		}
	}
	for _, g := range s.storages {
		s.disk += g.Size
	}
	s.vcpus = positive(config["sockets"], 1) * positive(config["cores"], 1)
	if v, there := config["vcpus"]; there {
		s.vcpus = positive(v, s.vcpus)
	}
	s.memory = positive(provision.Memory(config), 512)
	if cpu, _ := config["cpu"].(string); strings.TrimSpace(cpu) != "" {
		first, _, _ := strings.Cut(cpu, ",")
		model := strings.TrimPrefix(strings.TrimSpace(first), "cputype=")
		s.model = &model
	}
	return s
}

func (s *shape) addDisk(key, line string, block func(code, key string)) {
	if strings.HasPrefix(strings.TrimSpace(line), "/") {
		block("PASSTHROUGH_DEVICE", key)
		return
	}
	d, ok := provision.ParseDrive(line)
	switch {
	case !ok:
		block("UNSUPPORTED_DISK", key)
		return
	case d.Storage == "":
		return
	case strings.Contains(d.Storage+":"+d.Volume, "cloudinit"):
		block("CLOUD_INIT_DRIVE", key)
		return
	case d.Option("media") == "cdrom":
		block("CDROM_INSERTED", key)
		return
	}
	size := provision.MiB(d.Option("size"))
	if size <= 0 {
		s.unsized[d.Storage+":"+d.Volume] = d.Storage
	}
	i := slices.IndexFunc(s.storages, func(g diskGroup) bool { return g.Storage == d.Storage })
	if i < 0 {
		i = len(s.storages)
		s.storages = append(s.storages, diskGroup{Storage: d.Storage})
	}
	s.storages[i].Disks = append(s.storages[i].Disks, key)
	s.storages[i].Size += size
}

func (s *shape) addCard(key, line string) {
	bridge, _ := option(line, "bridge")
	if bridge == "" {
		return
	}
	i := slices.IndexFunc(s.bridges, func(g cardGroup) bool { return g.Bridge == bridge })
	if i < 0 {
		i = len(s.bridges)
		s.bridges = append(s.bridges, cardGroup{Bridge: bridge, Tags: []int{}})
	}
	g := &s.bridges[i]
	g.Cards = append(g.Cards, key)
	add := func(tag int) {
		if !slices.Contains(g.Tags, tag) {
			g.Tags = append(g.Tags, tag)
		}
	}
	text, _ := option(line, "tag")
	if tag, ok := loose.Whole(text); ok && tag > 0 {
		add(tag)
	}
	if _, trunks := option(line, "trunks"); trunks {
		add(0)
	}
}

// same reports whether a machine still is what was checked.
func (s shape) same(other shape) bool {
	text := func(s shape) string {
		model := "-"
		if s.model != nil {
			model = "=" + *s.model
		}
		return fmt.Sprint(s.storages, s.bridges, s.disk, s.vcpus, s.memory, model, s.blockers, s.unsized)
	}
	return text(s) == text(other)
}

// mapping says where the disks and the cards of a machine go.
type mapping struct {
	Storages map[string]string `json:"storageMap"`
	Bridges  map[string]string `json:"bridgeMap"`
}

// check says what is wrong with a mapping to a datacenter.
func (m mapping) check(s shape, to *datacenter) (out []blocker) {
	var cards []blocker
	for _, g := range s.storages {
		target := m.Storages[g.Storage]
		if target == "" {
			out = append(out, blocker{Code: "STORAGE_NOT_MAPPED", Context: object{"storage": g.Storage}})
		} else if !slices.Contains(to.storages(), target) {
			out = append(out, blocker{Code: "STORAGE_NOT_IN_TARGET_VDC", Context: object{"storage": target}})
		}
	}
	for _, g := range s.bridges {
		target := m.Bridges[g.Bridge]
		if target == "" {
			out = append(out, blocker{Code: "NETWORK_NOT_MAPPED", Context: object{"bridge": g.Bridge}})
			continue
		}
		on := slices.IndexFunc(to.networks, func(n network) bool { return n.Bridge == target })
		if on < 0 {
			out = append(out, blocker{Code: "NETWORK_NOT_IN_TARGET_VDC", Context: object{"bridge": target}})
			continue
		}
		if len(g.Tags) > 0 && slices.ContainsFunc(to.networks, func(n network) bool { return n.Bridge == target && n.Kind == "vnet" }) {
			cards = append(cards, blocker{Code: "VLAN_TAG_ON_VNET", Context: object{"bridge": target}})
			continue
		}
		for _, tag := range g.Tags {
			if !slices.ContainsFunc(to.ranges, func(r tagRange) bool { return r.Bridge == target && r.Start <= tag && tag <= r.End }) {
				cards = append(cards, blocker{Code: "VLAN_TAG_NOT_ALLOWED", Context: object{"bridge": target, "tag": tag}})
				break
			}
		}
	}
	return append(out, cards...)
}

// pairs writes a mapping as Proxmox takes it, such as "a:b,c:d".
func pairs(m map[string]string) (string, error) {
	var out []string
	for _, from := range slices.SortedFunc(maps.Keys(m), loose.Compare) {
		if !idForm.MatchString(from) || !idForm.MatchString(m[from]) {
			return "", fmt.Errorf("Invalid storage or bridge id in mapping: %s", from) //nolint:staticcheck // shown to users
		}
		out = append(out, from+":"+m[from])
	}
	return strings.Join(out, ","), nil
}

// limited writes the limits of the target's storage policy on a disk. Without a
// policy there, it takes off those that a policy of the source has put on it.
func limited(line string, target map[string]tenant.StoragePolicy, hadPolicy bool) string {
	d, ok := provision.ParseDrive(line)
	if !ok || d.Storage == "" {
		return line
	}
	if _, there := target[d.Storage]; there {
		return guests.WithLimits(line, target)
	}
	if !hadPolicy {
		return line
	}
	out := []string{d.Storage + ":" + d.Volume}
	for _, o := range d.Options {
		if !speedLimit.MatchString(o[0]) {
			out = append(out, o[0]+"="+o[1])
		}
	}
	return strings.Join(out, ",")
}

type hostNode struct {
	Node   string  `json:"node"`
	Status string  `json:"status"`
	Most   float64 `json:"maxmem"`
	Used   float64 `json:"mem"`
}

// roomiest picks the node with the most free memory, "" when none has enough.
func roomiest(nodes []hostNode, mb float64) string {
	nodes = slices.DeleteFunc(slices.Clone(nodes), func(n hostNode) bool { return n.Most-n.Used < mb*(1<<20) })
	if len(nodes) == 0 {
		return ""
	}
	return slices.MinFunc(nodes, func(a, b hostNode) int {
		if free := (b.Most - b.Used) - (a.Most - a.Used); free != 0 {
			return int(math.Copysign(1, free))
		}
		return loose.Compare(a.Node, b.Node)
	}).Node
}

// runs reports whether a node knows the machine type that a guest runs with.
// What is not known does not stop a move.
func runs(running string, machines []object) bool {
	if running == "" || len(machines) == 0 {
		return true
	}
	base, _, _ := strings.Cut(running, "+")
	return slices.ContainsFunc(machines, func(m object) bool {
		id, _ := m["id"].(string)
		return id == base || strings.HasPrefix(id, base+"+")
	})
}

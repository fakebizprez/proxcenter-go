package migrations

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// The choices of a migration, as a request sends them. What comes out here is
// stored on the job, and the engine builds commands and the new machine from it.

// set reports whether a value was sent. An empty text counts as none.
func set(v any) bool { return v != nil && v != "" }

// yes reads a switch, which some clients send as a text.
func yes(v any) bool { return v == true || v == "true" }

// entry reads an object of a list. JavaScript takes a list for an object too.
func entry(v any) (loose.Object, bool) {
	if _, list := v.([]any); list {
		return loose.Object{}, true
	}
	o, ok := v.(object)
	return o, ok
}

const usualCPU = "x86-64-v2-AES"

// The processors that Proxmox knows by name. A cluster may add its own.
var (
	knownCPUs = strings.Fields(`host max kvm64 kvm32 qemu64 qemu32 x86-64-v2 x86-64-v2-AES x86-64-v3 x86-64-v4 486 pentium pentium2 pentium3
		Conroe Penryn Nehalem Nehalem-IBRS Westmere Westmere-IBRS SandyBridge SandyBridge-IBRS IvyBridge IvyBridge-IBRS
		Haswell Haswell-IBRS Haswell-noTSX Haswell-noTSX-IBRS Broadwell Broadwell-IBRS Broadwell-noTSX Broadwell-noTSX-IBRS
		Skylake-Client Skylake-Client-IBRS Skylake-Client-noTSX-IBRS Skylake-Client-v4 Skylake-Server Skylake-Server-IBRS Skylake-Server-noTSX-IBRS Skylake-Server-v4 Skylake-Server-v5
		Cascadelake-Server Cascadelake-Server-noTSX Cascadelake-Server-v2 Cascadelake-Server-v4 Cascadelake-Server-v5 Cooperlake Cooperlake-v2
		Icelake-Client Icelake-Client-noTSX Icelake-Server Icelake-Server-noTSX Icelake-Server-v3 Icelake-Server-v4 Icelake-Server-v5 Icelake-Server-v6
		SapphireRapids SapphireRapids-v2 GraniteRapids KnightsMill athlon phenom Opteron_G1 Opteron_G2 Opteron_G3 Opteron_G4 Opteron_G5
		EPYC EPYC-IBPB EPYC-v3 EPYC-v4 EPYC-Rome EPYC-Rome-v2 EPYC-Rome-v3 EPYC-Rome-v4 EPYC-Milan EPYC-Milan-v2 EPYC-Genoa coreduo core2duo`)
	customCPU = regexp.MustCompile(`^custom-[A-Za-z0-9_.-]{1,57}$`)
)

func processorOf(v any) (string, error) {
	if !set(v) {
		return usualCPU, nil
	}
	if s, _ := v.(string); slices.Contains(knownCPUs, s) || customCPU.MatchString(s) {
		return s, nil
	}
	return "", errors.New("cpuType must be a QEMU CPU model known to Proxmox (for example x86-64-v2-AES, x86-64-v3, x86-64-v4, host, kvm64) or a custom-<name> model")
}

var leadingDigits = regexp.MustCompile(`^\s*[+-]?\d+`)

// tagOf reads a VLAN, and 0 when none was sent. It stops at the first odd
// character of a text, as parseInt does.
func tagOf(v any) (int, error) {
	if !set(v) {
		return 0, nil
	}
	if s, text := v.(string); text {
		v = nil
		if n, err := strconv.Atoi(strings.TrimSpace(leadingDigits.FindString(s))); err == nil {
			v = float64(n)
		}
	}
	tag, ok := within(v, 1, 4094)
	if !ok {
		return 0, errors.New("vlanTag must be an integer between 1 and 4094")
	}
	return tag, nil
}

// hardwareOf reads the size of the new machine, nil without a choice.
func hardwareOf(v any) (object, error) {
	if v == nil {
		return nil, nil
	}
	o, ok := v.(object)
	if !ok {
		return nil, errors.New("hardware must be an object")
	}
	out := object{}
	for _, part := range []struct {
		name        string
		least, most int
	}{{"cores", 1, 128}, {"sockets", 1, 4}, {"memoryMB", 16, 4194304}} {
		if !set(o[part.name]) {
			continue
		}
		n, ok := within(o[part.name], part.least, part.most)
		if !ok {
			return nil, fmt.Errorf("hardware.%s must be an integer between %d and %d", part.name, part.least, part.most)
		}
		out[part.name] = n
	}
	if keys := o["efiPreEnrolledKeys"]; keys == false {
		out["efiPreEnrolledKeys"] = false
	} else if keys != nil && keys != true {
		return nil, errors.New("hardware.efiPreEnrolledKeys must be a boolean")
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// Card says where one network card of a machine is connected.
type Card struct {
	Index   int    `json:"index"`
	Bridge  string `json:"bridge"`
	Tag     int    `json:"vlanTag,omitempty"`
	Model   string `json:"model,omitempty"`
	Address string `json:"macMode,omitempty"` // "" keeps that of the source
	MAC     string `json:"mac,omitempty"`     // the address of its own, with "custom"
}

const mostCards = 32

var cardModels = []string{"virtio", "e1000", "e1000e", "vmxnet3", "rtl8139"}

func cardsOf(v any) ([]Card, error) {
	if v == nil {
		return nil, nil
	}
	rows, ok := v.([]any)
	if !ok {
		return nil, errors.New("nics must be an array")
	}
	if len(rows) > mostCards {
		return nil, fmt.Errorf("nics cannot hold more than %d entries", mostCards)
	}
	var out []Card
	for _, row := range rows {
		o, ok := entry(row)
		if !ok {
			return nil, errors.New("nics entries must be objects")
		}
		var card Card
		if card.Index, ok = within(o["index"], 0, mostCards-1); !ok {
			return nil, fmt.Errorf("nics[].index must be an integer between 0 and %d", mostCards-1)
		}
		if slices.ContainsFunc(out, func(c Card) bool { return c.Index == card.Index }) {
			return nil, fmt.Errorf("nics[].index %d is listed twice", card.Index)
		}
		if card.Bridge = strings.TrimSpace(o.String("bridge")); !targetBridge.MatchString(card.Bridge) {
			return nil, fmt.Errorf("nics[%d].bridge must be a bridge or VNet name", card.Index)
		}
		if set(o["vlanTag"]) {
			if card.Tag, ok = within(o["vlanTag"], 1, 4094); !ok {
				return nil, fmt.Errorf("nics[%d].vlanTag must be an integer between 1 and 4094", card.Index)
			}
		}
		if card.Model = o.String("model"); set(o["model"]) && !slices.Contains(cardModels, card.Model) {
			return nil, fmt.Errorf("nics[%d].model must be one of %s", card.Index, strings.Join(cardModels, ", "))
		}
		switch mode := o["macMode"]; {
		case !set(mode) || mode == "keep":
			if set(o["mac"]) {
				return nil, fmt.Errorf(`nics[%d].mac needs macMode "custom"`, card.Index)
			}
		case mode == "regenerate":
			card.Address = "regenerate"
		case mode == "custom":
			if card.Address, card.MAC = "custom", addressOf(o.String("mac")); card.MAC == "" {
				return nil, fmt.Errorf("nics[%d].mac must be a unicast MAC address such as BC:24:11:12:34:56", card.Index)
			}
		default:
			return nil, fmt.Errorf("nics[%d].macMode must be one of keep, regenerate, custom", card.Index)
		}
		out = append(out, card)
	}
	slices.SortFunc(out, func(a, b Card) int { return a.Index - b.Index })
	return out, nil
}

var addressForm = regexp.MustCompile(`^([0-9A-F]{2}:){5}[0-9A-F]{2}$`)

// addressOf reads the address of a single card, "" when it is none.
func addressOf(s string) string {
	mac := strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(s)), "-", ":")
	if !addressForm.MatchString(mac) || strings.ContainsRune("13579BDF", rune(mac[1])) || mac == "00:00:00:00:00:00" {
		return ""
	}
	return mac
}

// DiskOptions are the switches of a disk. nil leaves the choice to the server.
type DiskOptions struct {
	Discard  *bool `json:"discard,omitempty"`
	IOThread *bool `json:"iothread,omitempty"`
	SSD      *bool `json:"ssd,omitempty"`
}

// optionsOf reads the switches of a disk, and names the first that is none.
func optionsOf(o object) (out DiskOptions, wrong string) {
	for _, s := range []struct {
		name string
		to   **bool
	}{{"discard", &out.Discard}, {"iothread", &out.IOThread}, {"ssd", &out.SSD}} {
		if o[s.name] == nil {
			continue
		}
		on, ok := o[s.name].(bool)
		if !ok {
			return out, s.name
		}
		*s.to = &on
	}
	return out, ""
}

// diskOptionsOf reads the switches of all disks, nil without any.
func diskOptionsOf(v any) (*DiskOptions, error) {
	if v == nil {
		return nil, nil
	}
	o, ok := v.(object)
	if !ok {
		return nil, errors.New("diskOptions must be an object")
	}
	out, wrong := optionsOf(o)
	if wrong != "" {
		return nil, fmt.Errorf("diskOptions.%s must be a boolean", wrong)
	}
	if out == (DiskOptions{}) {
		return nil, nil
	}
	return &out, nil
}

// DiskChoice is what the operator chose for one disk of the source.
type DiskChoice struct {
	Index   int    `json:"index"`
	Exclude bool   `json:"exclude,omitempty"`
	Storage string `json:"targetStorage,omitempty"`
	Bus     string `json:"bus,omitempty"`
	DiskOptions
}

const mostChoices = 64

var diskBuses = []string{"auto", "scsi", "sata"}

// disksOf reads the choices for single disks. One without a choice is left out.
func disksOf(v any) ([]DiskChoice, error) {
	if v == nil {
		return nil, nil
	}
	rows, ok := v.([]any)
	if !ok {
		return nil, errors.New("disks must be an array")
	}
	if len(rows) > mostChoices {
		return nil, fmt.Errorf("disks cannot hold more than %d entries", mostChoices)
	}
	var out []DiskChoice
	seen := map[int]bool{}
	for _, row := range rows {
		o, ok := entry(row)
		if !ok {
			return nil, errors.New("disks entries must be objects")
		}
		var d DiskChoice
		if d.Index, ok = within(o["index"], 0, mostChoices-1); !ok {
			return nil, fmt.Errorf("disks[].index must be an integer between 0 and %d", mostChoices-1)
		}
		if seen[d.Index] {
			return nil, fmt.Errorf("disks[].index %d is listed twice", d.Index)
		}
		seen[d.Index] = true
		if d.Exclude, ok = o["exclude"].(bool); !ok && o["exclude"] != nil {
			return nil, fmt.Errorf("disks[%d].exclude must be a boolean", d.Index)
		}
		if d.Exclude {
			if d.Index == 0 {
				return nil, errors.New("disks[0] is the boot disk and cannot be excluded")
			}
			out = append(out, d)
			continue
		}
		if set(o["targetStorage"]) {
			var err error
			if d.Storage, err = nodessh.StorageName(o.String("targetStorage")); err != nil {
				return nil, fmt.Errorf("disks[%d].targetStorage must be a storage name", d.Index)
			}
		}
		if set(o["bus"]) {
			if d.Bus = o.String("bus"); !slices.Contains(diskBuses, d.Bus) {
				return nil, fmt.Errorf("disks[%d].bus must be one of %s", d.Index, strings.Join(diskBuses, ", "))
			}
			if d.Bus == "auto" {
				d.Bus = ""
			}
		}
		var wrong string
		if d.DiskOptions, wrong = optionsOf(o); wrong != "" {
			return nil, fmt.Errorf("disks[%d].%s must be a boolean", d.Index, wrong)
		}
		if d != (DiskChoice{Index: d.Index}) {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b DiskChoice) int { return a.Index - b.Index })
	return out, nil
}

// wish is what a request asks for its machine, or for all machines of a batch.
type wish struct {
	loose.Object
	source, target, storage string

	config object   // of every job, without what is about its machine
	vmid   int      // 0 for the next free one
	device string   // the adapter of the source to copy through
	tagged bool     // some card gets a VLAN
	vmware bool     // some choice is for VMware alone
	buses  bool     // some disk gets a bus of the caller's choice
	macs   []string // addresses that cards get
	limit  *Limit   // of the batch
}

// plain reads a text without control characters, or "" when none was sent.
func plain(o loose.Object, name string) (string, error) {
	s := o.String(name)
	if s == "" && loose.Truthy(o[name]) || controls(s) {
		return "", bad(name + " must be a text without control characters")
	}
	return s, nil
}

func controls(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f })
}

// read reads what the new machines look like, which decides what rights the
// caller needs.
func (w *wish) read() error {
	if _, err := nodessh.StorageName(w.storage); err != nil {
		return bad("Invalid targetStorage")
	}
	if folder := w.Object["tempStorage"]; set(folder) {
		if _, err := nodessh.AbsPath(strings.TrimSpace(w.String("tempStorage"))); err != nil {
			return bad("Invalid tempStorage: expected an absolute path without spaces or shell characters")
		}
		w.config["tempStorage"] = folder
	}
	if v := w.Object["targetVmid"]; set(v) {
		var ok bool
		if w.vmid, ok = within(v, 100, 999999999); !ok {
			return bad("targetVmid must be an integer between 100 and 999999999")
		}
		w.config["targetVmid"] = w.vmid
	}
	tag, err := tagOf(w.Object["vlanTag"])
	if err != nil {
		return bad(err.Error())
	}
	if tag != 0 {
		w.config["vlanTag"] = tag
	}
	cpu, err := processorOf(w.Object["cpuType"])
	if err != nil {
		return bad(err.Error())
	}
	w.config["cpuType"] = cpu
	hardware, err := hardwareOf(w.Object["hardware"])
	if err != nil {
		return bad(err.Error())
	}
	cards, err := cardsOf(w.Object["nics"])
	if err != nil {
		return bad(err.Error())
	}
	disks, err := disksOf(w.Object["disks"])
	if err != nil {
		return bad(err.Error())
	}
	policy := w.Object["macPolicy"]
	if set(policy) && policy != "keep" && policy != "regenerate" {
		return bad(`macPolicy must be "keep" or "regenerate"`)
	}
	options, err := diskOptionsOf(w.Object["diskOptions"])
	if err != nil {
		return bad(err.Error())
	}
	networks, err := networksOf(w.Object["networkMap"])
	if err != nil {
		return bad(err.Error())
	}
	bridge := "vmbr0"
	if w.Has("networkBridge") {
		if bridge = w.String("networkBridge"); !targetBridge.MatchString(bridge) {
			return bad("networkBridge must be a bridge or VNet name")
		}
	}
	w.config["networkBridge"] = bridge
	if hardware != nil {
		w.config["hardware"] = hardware
	}
	if cards != nil {
		w.config["nics"] = cards
	}
	if disks != nil {
		w.config["disks"] = disks
	}
	if len(networks) > 0 {
		w.config["networkMap"] = networks
	}
	if policy == "regenerate" {
		w.config["macPolicy"] = policy
	}
	if options != nil {
		w.config["diskOptions"] = options
	}
	for _, c := range cards {
		if c.MAC != "" {
			if slices.Contains(w.macs, c.MAC) {
				return bad("nics[].mac lists the same MAC address on two adapters")
			}
			w.macs = append(w.macs, c.MAC)
		}
	}
	w.vmware = hardware != nil || cards != nil || disks != nil || len(networks) > 0
	w.buses = slices.ContainsFunc(disks, func(d DiskChoice) bool { return d.Bus != "" })
	w.tagged = tag != 0 || slices.ContainsFunc(cards, func(c Card) bool { return c.Tag != 0 }) || slices.ContainsFunc(networks, func(n Network) bool { return n.Tag != 0 })
	w.device = w.String("copyVmk")
	return nil
}

// readRun reads how the migration goes.
func (w *wish) readRun() error {
	if v := w.Object["downtimeBudgetSec"]; set(v) {
		n, ok := loose.Numeric(v)
		if !ok || n < 30 || n > 86400 {
			return bad("downtimeBudgetSec must be a number between 30 and 86400 seconds")
		}
		w.config["downtimeBudgetSec"] = n
	}
	if v := w.Object["zeroRateLimitMBps"]; set(v) {
		n, ok := within(v, 0, 100_000)
		if s, text := v.(string); !ok || text && strings.Trim(strings.TrimSpace(s), "0123456789") != "" {
			return bad("zeroRateLimitMBps must be 0 (unlimited) or an integer between 1 and 100000 MB/s")
		}
		w.config["zeroRateLimitMBps"] = n
	}
	var ok bool
	if w.limit, ok = limitOf(w.Object["copyRateLimit"]); !ok {
		return bad(`copyRateLimit must be { mbps } with mbps 0 (unlimited) or an integer between 1 and 100000 MB/s, and an optional schedule { from: "HH:MM", to: "HH:MM", tz, offHoursMbps }`)
	}
	if v := w.Object["copyVmk"]; set(v) {
		if !adapterForm.MatchString(w.device) {
			return bad(`copyVmk must be a VMkernel device ("vmk0")`)
		}
		w.config["copyVmk"] = w.device
	}
	if v := w.Object["cutoverMode"]; set(v) {
		if v != "auto" && v != "manual" {
			return bad(`cutoverMode must be "auto" or "manual"`)
		}
		w.config["cutoverMode"] = v
	}
	if v := w.Object["syncIntervalSec"]; set(v) {
		n := intervalOf(v)
		if n == 0 {
			return bad("syncIntervalSec must be an integer between 60 and 86400 seconds")
		}
		w.config["syncIntervalSec"] = n
	}
	if v := w.Object["v2vRoot"]; v != nil && strings.TrimSpace(loose.Text(v)) != "" {
		root := strings.TrimSpace(loose.Text(v))
		if !rootForm.MatchString(root) {
			return bad("v2vRoot must be a device or subvolume name as printed by virt-v2v, for example /dev/system/root")
		}
		w.config["v2vRoot"] = root
	}
	if v := w.Object["nfcConcurrency"]; v != nil {
		n, ok := within(v, 1, 8)
		if s, text := v.(string); !ok || text && strings.Trim(strings.TrimSpace(s), "0123456789") != "" {
			return bad("nfcConcurrency must be an integer between 1 and 8")
		}
		w.config["nfcConcurrency"] = n
	}
	w.config["startAfterMigration"] = yes(w.Object["startAfterMigration"])
	w.config["convertDisksToQcow2"] = yes(w.Object["convertDisksToQcow2"])

	// Node stores the rest as it is sent.
	for _, choice := range []struct {
		name string
		all  []string // the first is the usual one
	}{{"migrationType", []string{"cold", "warm", "live", "sshfs_boot"}}, {"transferMode", []string{"auto", "https", "sshfs", "v2v"}}} {
		w.config[choice.name] = choice.all[0]
		if w.Has(choice.name) {
			if !slices.Contains(choice.all, w.String(choice.name)) {
				return bad(choice.name + " must be one of " + strings.Join(choice.all, ", "))
			}
			w.config[choice.name] = w.String(choice.name)
		}
	}
	if v := w.Object["vddkLibdir"]; loose.Truthy(v) {
		if !folderForm.MatchString(w.String("vddkLibdir")) {
			return bad("vddkLibdir must be an absolute path")
		}
		w.config["vddkLibdir"] = v
	}
	if paths, _ := w.Object["diskPaths"].([]any); len(paths) > 0 {
		for _, p := range paths {
			s, _ := p.(string)
			if s == "" || controls(s) || slices.Contains(strings.Split(strings.ReplaceAll(s, `\`, "/"), "/"), "..") {
				return bad("diskPaths must list paths")
			}
		}
		w.config["diskPaths"] = paths
	}
	return nil
}

func (w *wish) is(kind string) bool { return w.config["migrationType"] == kind }

// fits checks the choices against the type of the source.
func (w *wish) fits(kind, sub string) error {
	source := kind
	if kind == "vmware" && sub == "vcenter" {
		source = "vcenter"
	}
	w.config["sourceType"] = source
	fromVMware := kind == "vmware"
	switch {
	case w.vmware && !fromVMware:
		return bad("hardware, nics, disks and networkMap overrides are only supported for VMware sources (ESXi and vCenter)")
	case w.is("live") && kind == "xcpng":
		return bad("Live migration is no longer available for XCP-ng; use Offline or Warm.")
	case w.is("warm") && kind == "xcpng" && sub != "xapi":
		return bad("Warm migration needs a direct XCP-ng pool connection; this connection goes through Xen Orchestra, which only supports offline migration.")
	case w.is("warm") && kind != "xcpng" && !fromVMware:
		return bad("Warm migration is only available for VMware and XCP-ng sources.")
	}
	convert, sent := w.Object["convertGuest"].(bool)
	if !sent && w.Object["convertGuest"] != nil {
		return bad("convertGuest must be a boolean")
	}
	converts := w.is("warm") || w.is("cold") && fromVMware
	if sent && !converts {
		return bad("convertGuest is only available for warm migrations and offline migrations from VMware")
	}
	if w.buses && !(w.is("warm") && fromVMware) {
		return bad("disks[].bus is only available for warm migrations from VMware")
	}
	if converts {
		w.config["convertGuest"] = !sent || convert
	}
	if !w.is("warm") {
		w.limit = nil
	}
	return nil
}

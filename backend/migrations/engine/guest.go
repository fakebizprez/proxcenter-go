package engine

import (
	"cmp"
	"fmt"
	"html"
	"regexp"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
)

// guest is a converted machine as virt-v2v describes it, or as its source does.
type guest struct {
	name                   string
	memory, cores, sockets int
	efi, tpm               bool
	system                 string // as Proxmox names it
	cards                  []guestCard
	disks                  int
}

type guestCard struct{ model, mac, network string }

func (g guest) firmware() string {
	if g.efi {
		return "efi"
	}
	return "bios"
}

func (g guest) windows() bool { return strings.HasPrefix(g.system, "win") }

var (
	xmlName      = regexp.MustCompile(`<name>([^<]+)</name>`)
	xmlMemory    = regexp.MustCompile(`<memory([^>]*)>(\d+)</memory>`)
	xmlUnit      = regexp.MustCompile(`unit\s*=\s*["']([^"']+)["']`)
	xmlCPUs      = regexp.MustCompile(`<vcpu[^>]*>(\d+)</vcpu>`)
	xmlEFI       = regexp.MustCompile(`(?i)\bfirmware\s*=\s*["']efi["']|type=["']pflash["']|OVMF_(CODE|VARS)|<nvram[^>]*>`)
	xmlCard      = regexp.MustCompile(`(?s)<interface[^>]*>.*?</interface>`)
	xmlModel     = regexp.MustCompile(`<model\s+type\s*=\s*["']([^"']+)["']`)
	xmlMAC       = regexp.MustCompile(`<mac\s+address\s*=\s*["']([^"']+)["']`)
	xmlNetwork   = regexp.MustCompile(`<source\s+(?:network|bridge)\s*=\s*["']([^"']+)["']`)
	xmlDisk      = regexp.MustCompile(`(?s)<disk\s+type\s*=\s*["']file["'][^>]*>.*?</disk>`)
	xmlFile      = regexp.MustCompile(`<source\s+file\s*=\s*["']([^"']+)["']`)
	imageEnding  = regexp.MustCompile(`(?i)\.(vhdx|vhd|vmdk|qcow2|raw|img|vdi)$`)
	windowsLabel = regexp.MustCompile(`microsoft\.com/win/(2k\d+|\d+)`)
)

// units of memory, in bytes.
var units = map[string]float64{"b": 1, "bytes": 1, "kb": 1e3, "k": kib, "kib": kib, "mb": 1e6, "m": mib, "mib": mib, "gb": 1e9, "g": gib, "gib": gib, "tb": 1e12, "t": 1 << 40, "tib": 1 << 40}

// readGuest reads the domain that virt-v2v writes.
func readGuest(text string) guest {
	name := "vm"
	if m := first(xmlName, text); m != "" {
		name = strings.TrimSpace(m)
	}
	g := guest{name: nameOf(imageEnding.ReplaceAllString(name, ""), "vm"), memory: 1024, cores: 1, sockets: 1, efi: xmlEFI.MatchString(text)}
	if m := xmlMemory.FindStringSubmatch(text); m != nil {
		n, _ := strconv.ParseFloat(m[2], 64)
		unit, known := units[strings.ToLower(cmp.Or(first(xmlUnit, m[1]), "KiB"))]
		if !known {
			unit = kib
		}
		g.memory = int(round(n * unit / mib))
	}
	if m := first(xmlCPUs, text); m != "" {
		g.cores, _ = strconv.Atoi(m)
	}
	g.system = labelled(strings.ToLower(text) + " " + strings.ToLower(name))
	for _, card := range xmlCard.FindAllString(text, -1) {
		g.cards = append(g.cards, guestCard{cmp.Or(first(xmlModel, card), "virtio"), first(xmlMAC, card), html.UnescapeString(first(xmlNetwork, card))})
	}
	for _, disk := range xmlDisk.FindAllString(text, -1) {
		if xmlFile.MatchString(disk) {
			g.disks++
		}
	}
	return g
}

// labelled finds the type of system in what a domain says about it.
func labelled(text string) string {
	if v := first(windowsLabel, text); v != "" {
		switch v {
		case "11", "2k22", "2022", "2k25", "2025":
			return "win11"
		case "8":
			return "win8"
		case "7", "2k8":
			return "win7"
		}
		return "win10"
	}
	for _, s := range []struct {
		system string
		words  []string
	}{
		{"win10", []string{"microsoft.com/win", "microsoft windows"}}, {"win11", []string{"win11", "windows 11", "windows server 2022", "windows server 2025"}},
		{"win10", []string{"win10", "windows 10", "windows server 2019", "windows server 2016"}}, {"win8", []string{"win8", "windows 8"}}, {"win7", []string{"win7", "windows 7"}},
		{"win10", []string{"windows"}}, {"other", []string{"freebsd"}},
	} {
		for _, word := range s.words {
			if strings.Contains(text, word) {
				return s.system
			}
		}
	}
	return "l26"
}

var vmwareWindows = []struct {
	form   *regexp.Regexp
	system string
}{
	{regexp.MustCompile(`win(dows)?\s*(11|server\s*202[25])|win.?11|winserver20[2][25]|windows11srv`), "win11"},
	{regexp.MustCompile(`win(dows)?\s*(10|server\s*20(16|19))|win.?10|winserver201[69]|windows9srv|windows10srv|win2k1[69]`), "win10"},
	{regexp.MustCompile(`win(dows)?\s*8|win.?8`), "win8"},
	{regexp.MustCompile(`win(dows)?\s*7|win.?7`), "win7"},
	{regexp.MustCompile(`windows`), "win10"},
}

// asInVMware takes over what the source says, because virt-v2v knows less when
// it converts the disks alone. It returns a line for the log.
func (g *guest) asInVMware(m *hypervisors.Machine, converted bool) string {
	system, said := g.system, strings.ToLower(m.GuestOS+" "+m.GuestID)
	for _, w := range vmwareWindows {
		if w.form.MatchString(said) {
			system = w.system
			break
		}
	}
	before, what := *g, "virt-v2v defaults"
	if !converted {
		what = "the defaults"
	}
	g.cores, g.sockets, g.memory, g.efi, g.system, g.tpm = m.Cores, m.Sockets, m.MemoryMB, m.EFI, system, m.TPM
	if len(m.NICs) > 0 {
		model := "virtio"
		if !converted && m.Windows() {
			model = "e1000"
		}
		g.cards = nil
		for _, n := range m.NICs {
			g.cards = append(g.cards, guestCard{model, n.MAC, n.Network})
		}
	}
	return fmt.Sprintf("Overriding %s with vCenter source values: cores %d->%d, sockets %d->%d, memory %dMB->%dMB, firmware %s->%s, ostype %s->%s, NICs %d->%d",
		what, before.cores, g.cores, before.sockets, g.sockets, before.memory, g.memory, before.firmware(), g.firmware(), before.system, g.system, len(before.cards), len(m.NICs))
}

// asIn takes over the size of a machine of Hyper-V or Nutanix.
func (g *guest) asIn(s *hypervisors.Size) string {
	before := *g
	g.cores, g.memory = cmp.Or(s.Cores, g.cores), cmp.Or(s.MemoryMB, g.memory)
	line := fmt.Sprintf("Overriding virt-v2v defaults with %s source values: cores %d->%d, memory %dMB->%dMB", s.Of, before.cores, g.cores, before.memory, g.memory)
	if len(s.MACs) > 0 {
		model := "virtio"
		if len(before.cards) > 0 {
			model = before.cards[0].model
		}
		g.cards = nil
		for _, mac := range s.MACs {
			g.cards = append(g.cards, guestCard{model: model, mac: mac})
		}
		line += fmt.Sprintf(", NICs %d->%d", len(before.cards), len(g.cards))
	}
	return line
}

// fromGuest maps a guest to a machine. Without one it gets a usual size.
func (c Choices) fromGuest(g *guest) machine {
	m := machine{name: nameOf(c.VMName, "vm"), system: "l26", cores: 2, sockets: 1, memory: 2048, cpu: c.CPU, firmware: "seabios", board: "q35", tool: "enabled=0"}
	var cards []guestCard
	if g != nil {
		m.name, m.system, m.cores, m.sockets, m.memory, cards = nameOf(c.VMName, g.name), g.system, g.cores, g.sockets, g.memory, g.cards
		if g.efi {
			m.firmware, m.efi = "ovmf", c.efiDisk()
		}
		if g.tpm {
			m.tpm = c.tpmDisk()
		}
	}
	for i, n := range cards {
		m.nets = append(m.nets, c.net(c.card(i, n.network), n.model, n.mac))
	}
	if cards == nil {
		m.nets = []string{c.net(c.card(0, ""), "virtio", "")}
	}
	c.resize(&m)
	return m
}

// diskLetters names a disk as Linux does: a to z, and then aa, ab and so on.
func diskLetters(i int) string {
	out := ""
	for ; i >= 0; i = i/26 - 1 {
		out = string(rune('a'+i%26)) + out
	}
	return out
}

// domain describes downloaded disks to virt-v2v, which takes several disks of
// one machine only in this form.
func domain(name string, memory, cpus int, disks []string) string {
	text := fmt.Sprintf("<domain type='kvm'>\n  <name>%s</name>\n  <memory unit='MiB'>%d</memory>\n  <vcpu>%d</vcpu>\n  <os>\n    <type arch='x86_64'>hvm</type>\n    <boot dev='hd'/>\n  </os>\n  <devices>\n",
		xmlText.Replace(cmp.Or(name, "proxcenter-v2v-vm")), max(128, memory), max(1, cpus))
	for i, d := range disks {
		text += fmt.Sprintf("    <disk type='file' device='disk'>\n      <driver name='qemu' type='vmdk'/>\n      <source file='%s'/>\n      <target dev='sd%s' bus='scsi'/>\n    </disk>\n", xmlText.Replace(d), diskLetters(i))
	}
	return text + "  </devices>\n</domain>\n"
}

var xmlText = strings.NewReplacer("<", "&lt;", ">", "&gt;", "&", "&amp;", `"`, "&quot;", "'", "&apos;")

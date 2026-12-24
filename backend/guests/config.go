package guests

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// facts is what the list of guests shows of a configuration.
type facts struct {
	CPU         *string  `json:"cpuType"`
	Controller  *string  `json:"scsihw"`
	Agent       bool     `json:"agentEnabled"`
	BIOS        *string  `json:"bios"`
	System      *string  `json:"ostype"`
	Machine     *string  `json:"machine"`
	Created     *float64 `json:"createdAt"` // in seconds
	OnBoot      bool     `json:"onboot"`
	Cores       *float64 `json:"cores"`
	Sockets     *float64 `json:"sockets"`
	Memory      *float64 `json:"memoryMb"`
	Description *string  `json:"description"`
	Fixed       []string `json:"configIps"` // addresses without DHCP
	MACs        []string `json:"macs"`
	Disks       *float64 `json:"diskTotal,omitempty"` // in bytes
	Cards       Cards    `json:"-"`
}

var (
	agentOption    = regexp.MustCompile(`(?:^|,)enabled=([01])`)
	createdOption  = regexp.MustCompile(`(?:^|,)\s*ctime=([0-9]+)`)
	initialAddress = regexp.MustCompile(`^ipconfig[0-9]+$`)
	macAddress     = regexp.MustCompile(`^[0-9A-F]{2}(?::[0-9A-F]{2}){5}$`)
	cardModels     = []string{"virtio", "e1000", "e1000-82540em", "e1000-82544gc", "e1000-82545em", "e1000e",
		"rtl8139", "vmxnet3", "ne2k_pci", "ne2k_isa", "pcnet", "i82551", "i82557b", "i82559er"}
)

// hasAgent reads the option "agent": "1", "0" or "enabled=1,type=virtio".
func hasAgent(config object) bool {
	text := loose.Text(config["agent"])
	if m := agentOption.FindStringSubmatch(text); m != nil {
		return m[1] == "1"
	}
	return strings.HasPrefix(text, "1")
}

func noFacts() facts { return facts{Fixed: []string{}, MACs: []string{}} }

func factsOf(config object, kind string) facts {
	text := func(name string) *string {
		if v := config[name]; loose.Truthy(v) {
			s := loose.Text(v)
			return &s
		}
		return nil
	}
	number := func(name string) *float64 {
		if n, ok := loose.Numeric(config[name]); ok {
			return &n
		}
		return nil
	}
	f := noFacts()
	f.CPU, f.Controller, f.BIOS, f.System, f.Machine = text("cpu"), text("scsihw"), text("bios"), text("ostype"), text("machine")
	f.Cores, f.Sockets, f.Memory = number("cores"), number("sockets"), number("memory")
	f.Agent, f.OnBoot = hasAgent(config), loose.Text(config["onboot"]) == "1"
	if m := createdOption.FindStringSubmatch(loose.Text(config["meta"])); m != nil {
		if at, _ := loose.Numeric(m[1]); at > 0 {
			f.Created = &at
		}
	}
	if d, ok := config["description"].(string); ok && strings.TrimSpace(d) != "" {
		f.Description = &d
	}
	disks := vdc.AttachedDisks(config, kind)
	f.Disks = &disks
	f.Cards = firewallCards(config)
	for _, key := range sortedKeys(config) {
		line, _ := config[key].(string)
		card := networkCard.MatchString(key)
		if !card && (kind == "lxc" || !initialAddress.MatchString(key)) {
			continue
		}
		for _, option := range strings.Split(line, ",") {
			name, value, ok := strings.Cut(option, "=")
			name, value = strings.TrimSpace(name), strings.TrimSpace(value)
			switch {
			case !ok:
			case card && (name == "macaddr" || name == "hwaddr" || kind != "lxc" && slices.Contains(cardModels, name)):
				addMAC(&f.MACs, value)
			case (name == "ip" || name == "ip6") && (!card || kind == "lxc"):
				addAddress(&f.Fixed, value)
			}
		}
	}
	return f
}

func addNew(to *[]string, value string) {
	if !slices.Contains(*to, value) {
		*to = append(*to, value)
	}
}

func addMAC(to *[]string, value string) {
	mac := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(value), "-", ":"))
	if macAddress.MatchString(mac) && mac != "00:00:00:00:00:00" {
		addNew(to, mac)
	}
}

// addAddress adds an address worth searching for: not a loopback, link-local or
// multicast one, and not a word such as "dhcp".
func addAddress(to *[]string, value string) {
	value, _, _ = strings.Cut(value, "/")
	value = strings.TrimSpace(value)
	ip, err := netip.ParseAddr(strings.Trim(value, "[]"))
	if err != nil {
		return
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.Is4() && (ip.As4()[0] == 0 || ip.As4()[0] >= 224) {
		return
	}
	addNew(to, value)
}

// liveAddresses reads what the agent of a virtual machine, or Proxmox for a
// container, says about the network cards.
func liveAddresses(cards []object) (ips, macs []string) {
	for _, card := range cards {
		mac := card["hardware-address"]
		if mac == nil {
			mac = card["hwaddr"]
		}
		addMAC(&macs, loose.Text(mac))
		list, _ := card["ip-addresses"].([]any)
		for _, v := range list {
			address, _ := v.(map[string]any)
			addAddress(&ips, loose.Text(address["ip-address"]))
		}
		addAddress(&ips, loose.Text(card["inet"]))
		addAddress(&ips, loose.Text(card["inet6"]))
	}
	return ips, macs
}

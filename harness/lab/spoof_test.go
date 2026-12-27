package lab

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// asks sends one call as ProxCenter does, and returns the status, the data and
// what the cluster says about a refusal.
func asks(t *testing.T, c *Cluster, method, path string, pairs ...string) (status int, data any, says string) {
	t.Helper()
	form := url.Values{}
	for i := 0; i < len(pairs); i += 2 {
		form.Set(pairs[i], pairs[i+1])
	}
	address, body := c.URL+"/api2/json"+path, ""
	if method == http.MethodGet || method == http.MethodDelete {
		address += "?" + form.Encode()
	} else {
		body = form.Encode()
	}
	r, err := http.NewRequestWithContext(t.Context(), method, address, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "PVEAPIToken="+Token)
	client := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // our own stand-in
	defer client.CloseIdleConnections()
	answer, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	var out struct {
		Data    any
		Message string
	}
	if err := json.NewDecoder(answer.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return answer.StatusCode, out.Data, out.Message
}

// does expects that a call works.
func does(t *testing.T, c *Cluster, method, path string, pairs ...string) any {
	t.Helper()
	status, data, says := asks(t, c, method, path, pairs...)
	if status != http.StatusOK {
		t.Fatalf("%s %s: %d %s", method, path, status, says)
	}
	return data
}

// refuses expects that a call is refused with a status and some words.
func refuses(t *testing.T, c *Cluster, want int, words, method, path string, pairs ...string) {
	t.Helper()
	if status, _, says := asks(t, c, method, path, pairs...); status != want || !strings.Contains(says, words) {
		t.Errorf("%s %s %v: %d %q, want %d and something about %q", method, path, pairs, status, says, want, words)
	}
}

const (
	webMAC  = "BC:24:11:00:00:01"
	webLink = "fe80::be24:11ff:fe00:1" // made from webMAC
	dbMAC   = "BC:24:11:00:00:02"
	dbLink  = "fe80::be24:11ff:fe00:2"
)

// street has a machine and a container on one network, both with a firewall that
// lets everything in.
func street(t *testing.T) *Cluster {
	c := New(t, "pve1", nil)
	c.Firewall(true)
	c.Put(100, Guest{Kind: "qemu", Status: "running", Config: obj{"name": "web", "net0": "virtio=" + webMAC + ",bridge=vmbr0,firewall=1", "net1": "virtio=BC:24:11:00:01:01,bridge=vmbr1"}})
	c.Put(101, Guest{Kind: "lxc", Status: "running", Config: obj{"hostname": "db", "net0": "name=eth0,bridge=vmbr0,firewall=1,hwaddr=" + dbMAC + ",ip=10.0.0.11/24,ip6=fd00::11/64"}})
	c.Wall(100, obj{"enable": 1, "policy_in": "ACCEPT", "ipfilter": 1})
	c.Wall(101, obj{"enable": 1, "policy_in": "ACCEPT", "ipfilter": 1})
	return c
}

func TestSpoof(t *testing.T) {
	t.Run("sets", spoofSets)
	t.Run("options", spoofOptions)
	t.Run("filter", spoofFilter)
	t.Run("container", spoofContainer)
	t.Run("switches", spoofSwitches)
	t.Run("outbound", spoofOutbound)
	t.Run("empty machine", spoofEmptyMachine)
	t.Run("uptime", spoofUptime)
	t.Run("copy", spoofCopy)
	t.Run("backup", spoofBackup)
	t.Run("new card", spoofNewCard)
	t.Run("pool", spoofPool)
	t.Run("other new guests", spoofMade)
}

// The IP sets of a guest behave as those of the cluster: with a digest, and what
// is not empty stays.
func spoofSets(t *testing.T) {
	c := street(t)
	const sets = "/nodes/pve1/qemu/100/firewall/ipset"
	digestOf := func(path string) string {
		rows := does(t, c, "GET", path).([]any)
		if len(rows) == 0 {
			t.Fatalf("%s is empty", path)
		}
		return rows[0].(obj)["digest"].(string)
	}
	does(t, c, "POST", sets, "name", "pcw-net0", "comment", "[pc-wall]")
	refuses(t, c, 400, "already exists", "POST", sets, "name", "pcw-net0")
	refuses(t, c, 500, "no such IPSet", "POST", sets+"/other", "cidr", "10.0.0.1")
	does(t, c, "POST", sets+"/pcw-net0", "cidr", "10.0.0.10/32", "comment", "[pc-wall]")
	old := digestOf(sets + "/pcw-net0")
	refuses(t, c, 400, "already exists", "POST", sets+"/pcw-net0", "cidr", "10.0.0.10")
	refuses(t, c, 400, "zero prefix", "POST", sets+"/pcw-net0", "cidr", "0.0.0.0/0")
	refuses(t, c, 400, "zero prefix", "POST", sets+"/pcw-net0", "cidr", "::/0")
	refuses(t, c, 400, "valid IP address", "POST", sets+"/pcw-net0", "cidr", "10.0.0.300")
	does(t, c, "POST", sets+"/pcw-net0", "cidr", "10.0.1.7/24", "nomatch", "1") // the network, without the rest of the address
	if got, want := c.Sets(100), map[string][]string{"pcw-net0 [pc-wall]": {"!10.0.1.0/24", "10.0.0.10 [pc-wall]"}}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the sets are %q, want %q", got, want)
	}
	refuses(t, c, 500, "file changed by other user", "DELETE", sets+"/pcw-net0/10.0.1.0/24", "digest", old)
	does(t, c, "PUT", sets+"/pcw-net0/10.0.1.0/24", "comment", "mine", "digest", digestOf(sets+"/pcw-net0"))
	does(t, c, "DELETE", sets+"/pcw-net0/10.0.1.0/24", "digest", digestOf(sets+"/pcw-net0"))
	refuses(t, c, 500, "not empty", "DELETE", sets+"/pcw-net0")

	list := digestOf(sets)
	does(t, c, "POST", sets, "name", "ipfilter-net1", "comment", "by hand")
	refuses(t, c, 500, "file changed by other user", "POST", sets, "name", "ipfilter-net0", "rename", "pcw-net0", "digest", list)
	refuses(t, c, 400, "does already exist", "POST", sets, "name", "ipfilter-net1", "rename", "pcw-net0")
	refuses(t, c, 400, "does not exist", "POST", sets, "name", "ipfilter-net0", "rename", "pcw-net9")
	does(t, c, "POST", sets, "name", "ipfilter-net0", "rename", "pcw-net0", "digest", digestOf(sets))
	if got, want := c.Sets(100), map[string][]string{"ipfilter-net0 [pc-wall]": {"10.0.0.10 [pc-wall]"}, "ipfilter-net1 by hand": {}}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the sets are %q, want %q", got, want)
	}
	does(t, c, "DELETE", sets+"/ipfilter-net0", "force", "1")
	does(t, c, "DELETE", sets+"/ipfilter-net1")
	if got := c.Sets(100); len(got) != 0 {
		t.Errorf("these sets are left: %q", got)
	}

	// A rule may name a set of its guest, one of the cluster, and nothing else.
	const rules = "/nodes/pve1/qemu/100/firewall/rules"
	c.GuestSet(100, "friends", "", "10.0.0.20")
	does(t, c, "POST", rules, "type", "out", "action", "ACCEPT", "dest", "+guest/friends")
	refuses(t, c, 400, "no such ipset", "POST", rules, "type", "out", "action", "ACCEPT", "dest", "+nobody")
}

func spoofOptions(t *testing.T) {
	c := street(t)
	const options = "/nodes/pve1/qemu/100/firewall/options"
	old := does(t, c, "GET", options).(obj)["digest"].(string)
	does(t, c, "PUT", options, "policy_out", "DROP", "digest", old)
	refuses(t, c, 500, "file changed by other user", "PUT", options, "delete", "policy_in", "digest", old)
	does(t, c, "PUT", options, "macfilter", "1", "delete", "policy_in,ipfilter")
	refuses(t, c, 400, "no such option", "PUT", options, "delete", "policy")
	refuses(t, c, 400, "policy", "PUT", options, "policy", "DROP")
	refuses(t, c, 400, "policy_in", "PUT", options, "policy_in", "PASS")
	if got, want := c.WallOptions(100), (obj{"enable": 1, "policy_out": "DROP", "macfilter": 1}); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the options are %v, want %v", got, want)
	}
}

// says checks through which firewalls packets get.
func says(t *testing.T, c *Cluster, what string, want Firewalls, p Packet) {
	t.Helper()
	if p.VMID == 0 {
		p.VMID = 100
	}
	if got := c.Leaves(p); got != want {
		t.Errorf("%s leaves through %s, want %s", what, got, want)
	}
}

var everywhere = []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1", "fe80::/11", "fea0::/11"}

func tcp(from string) Packet { return Packet{From: from, To: "1.1.1.1", Proto: "tcp", Port: 443} }
func arp(from string) Packet { return Packet{From: from, To: "10.0.0.1", Proto: "arp"} }

var (
	lease  = Packet{From: "0.0.0.0", To: "255.255.255.255", Proto: "udp", SourcePort: 68, Port: 67}
	lease6 = Packet{From: webLink, To: "ff02::1:2", Proto: "udp", SourcePort: 546, Port: 547}
)

// What a card may send from is in its set, and both kinds of firewall read that
// in their own way.
func spoofFilter(t *testing.T) {
	c := street(t)
	older := Firewalls{Early: true, Older: true}

	c.GuestSet(100, "ipfilter-net0", "", "10.0.0.10")
	says(t, c, "its own address", All, tcp("10.0.0.10"))
	says(t, c, "its own address in ARP", All, arp("10.0.0.10"))
	says(t, c, "the address of another guest", None, tcp("10.0.0.11"))
	says(t, c, "the gateway in ARP", None, arp("10.0.0.1"))
	says(t, c, "a foreign IPv6 address", None, Packet{From: "fd00::66", To: "fd00::1", Proto: "tcp", Port: 443})
	says(t, c, "a random link-local address", None, Packet{From: "fe80::1234", To: "fe80::1", Proto: "tcp", Port: 443})
	says(t, c, "a packet of an open connection", All, Packet{From: "10.0.0.11", To: "1.1.1.1", Proto: "tcp", Port: 443, Known: true})
	says(t, c, "ARP is never of a connection", None, Packet{From: "10.0.0.11", To: "10.0.0.1", Proto: "arp", Known: true})
	// The older one asks for a lease before its filter, the newer one after it.
	says(t, c, "a question for a lease", older, lease)
	// The older one adds the link-local address to a set by itself.
	says(t, c, "its link-local address", older, Packet{From: webLink, To: "fe80::1", Proto: "tcp", Port: 443})
	says(t, c, "a question for an IPv6 lease", older, lease6)
	// The newer one lets errors of ICMP through before everything else.
	says(t, c, "a forged error", Firewalls{Newer: true}, Packet{From: "10.0.0.11", To: "1.1.1.1", Proto: "icmp", ICMP: "time-exceeded"})
	says(t, c, "a forged ping", None, Packet{From: "10.0.0.11", To: "1.1.1.1", Proto: "icmp", ICMP: "echo-request"})
	says(t, c, "a card without its firewall", All, Packet{Card: "net1", From: "10.0.0.11", To: "10.0.0.1", Proto: "arp"})
	says(t, c, "a card that is not there", None, Packet{Card: "net2", From: "10.0.0.10", To: "10.0.0.1", Proto: "arp"})

	c.GuestSet(100, "ipfilter-net0", "", "10.0.0.10", "0.0.0.0", webLink)
	says(t, c, "a question for a lease with 0.0.0.0", All, lease)
	says(t, c, "a question whether an address is free", All, arp("0.0.0.0"))
	says(t, c, "its link-local address when it is in the set", All, Packet{From: webLink, To: "fe80::1", Proto: "tcp", Port: 443})
	says(t, c, "a question for a neighbor", All, Packet{From: webLink, To: "ff02::1:ff00:1", Proto: "ipv6-icmp", ICMP: "neighbor-solicitation"})
	says(t, c, "a router that is none", None, Packet{From: webLink, To: "ff02::1", Proto: "ipv6-icmp", ICMP: "router-advertisement"})

	c.GuestSet(100, "ipfilter-net0", "", everywhere...)
	for _, from := range []string{"10.0.0.10", "200.1.2.3", "fd00::66", "2001:db8::1", "fe80::1234", "febf::1"} {
		says(t, c, from+" with everything allowed", All, tcp(from))
	}
	says(t, c, "ARP with everything allowed", All, arp("200.1.2.3"))
	c.GuestSet(100, "ipfilter-net0", "", "8000::/1")
	says(t, c, "a random link-local address in a large network", Firewalls{Newer: true}, tcp("fe80::1234"))
	c.GuestSet(100, "ipfilter-net0", "", "fe80::/10")
	says(t, c, "a random link-local address in the exception itself", Firewalls{Newer: true}, tcp("fe80::1234"))

	c.GuestSet(100, "ipfilter-net0", "", "10.0.0.0/24", "10.0.0.0/25", "!10.0.0.1", "!10.0.0.64/26", "10.0.0.70")
	says(t, c, "a network inside another one", All, tcp("10.0.0.10"))
	says(t, c, "an exception", None, tcp("10.0.0.1"))
	// The older one takes the smallest network that fits, the newer one takes
	// every exception. Neither the newer one nor the early one knows exceptions
	// for ARP.
	says(t, c, "an address inside an exception", older, tcp("10.0.0.70"))
	says(t, c, "an exception in ARP", Firewalls{Early: true, Newer: true}, arp("10.0.0.1"))

	// Before 6.0.8 the older one filtered no ARP while no IPv4 address was allowed.
	c.GuestSet(100, "ipfilter-net0", "")
	says(t, c, "an address with an empty set", None, tcp("10.0.0.10"))
	says(t, c, "ARP with an empty set", Firewalls{Early: true}, arp("10.0.0.1"))
	c.GuestSet(100, "ipfilter-net0", "", "255.255.255.255")
	says(t, c, "ARP with a set for nobody", None, arp("10.0.0.1"))

	// Another hardware address.
	c.GuestSet(100, "ipfilter-net0", "", "10.0.0.10")
	stolen := tcp("10.0.0.10")
	stolen.MAC = dbMAC
	says(t, c, "a foreign MAC", None, stolen)
	told := arp("10.0.0.10")
	told.MAC = dbMAC
	says(t, c, "a foreign MAC in ARP", None, told)
	c.Wall(100, obj{"enable": 1, "ipfilter": 1, "macfilter": 0})
	says(t, c, "a foreign MAC without its filter", All, stolen)
	says(t, c, "a foreign MAC in ARP without its filter", All, told)
}

// The address in the configuration of a container.
func spoofContainer(t *testing.T) {
	c := street(t)
	of := func(p Packet) Packet { p.VMID = 101; return p }
	says(t, c, "a container without a set", All, of(tcp("10.0.0.11")))
	says(t, c, "a container without a set in ARP", All, of(arp("10.0.0.11")))
	says(t, c, "a container without a set in IPv6", All, of(tcp("fd00::11")))
	says(t, c, "a foreign address of a container", None, of(tcp("10.0.0.12")))
	says(t, c, "a container that asks for a neighbor", All, of(Packet{From: dbLink, To: "ff02::1:ff00:1", Proto: "ipv6-icmp", ICMP: "neighbor-solicitation"}))

	c.GuestSet(101, "ipfilter-net0", "", "10.0.0.20")
	says(t, c, "a container with a set of others", Firewalls{Early: true, Older: true}, of(tcp("10.0.0.11")))
	says(t, c, "a container with a set of others in ARP", Firewalls{Early: true, Older: true}, of(arp("10.0.0.11")))
	c.Wall(101, obj{"enable": 1})
	says(t, c, "a set without the option", Firewalls{Newer: true}, of(tcp("10.0.0.12")))
	says(t, c, "a container with only a set in ARP", Firewalls{Older: true, Newer: true}, of(arp("10.0.0.11")))
}

// A filter needs the firewall of the cluster, of the guest and of the card.
func spoofSwitches(t *testing.T) {
	c := street(t)
	c.GuestSet(100, "ipfilter-net0", "", "10.0.0.10")
	says(t, c, "a foreign address", None, tcp("10.0.0.11"))
	c.Firewall(false)
	says(t, c, "a foreign address while the cluster has no firewall", All, tcp("10.0.0.11"))
	c.Firewall(true)
	c.Wall(100, obj{"ipfilter": 1, "policy_out": "DROP"})
	says(t, c, "a foreign address while the guest has no firewall", All, tcp("10.0.0.11"))
	c.Wall(100, obj{"enable": 1, "ipfilter": 1})
	c.Change(100, func(g *Guest) { g.Config["net0"] = "virtio=" + webMAC + ",bridge=vmbr0,firewall=0" })
	says(t, c, "a foreign address while the card has no firewall", All, tcp("10.0.0.11"))
}

func spoofOutbound(t *testing.T) {
	c := street(t)
	c.GuestSet(100, "ipfilter-net0", "", "10.0.0.10", "0.0.0.0", webLink)
	c.GuestSet(100, "friends", "", "10.0.5.0/24")
	c.Shelve("group", "watch", "")
	c.Edit("group/watch", func([]map[string]any) []map[string]any {
		return []map[string]any{{"type": "in", "action": "DROP", "enable": 1}, {"type": "out", "action": "ACCEPT", "enable": 1, "proto": "udp", "dport": "514"}}
	})
	open := obj{"enable": 1, "ipfilter": 1, "policy_in": "ACCEPT"}
	c.Wall(100, open)
	says(t, c, "a connection without a policy", All, tcp("10.0.0.10"))
	open["policy_out"] = "DROP"
	c.Wall(100, open,
		obj{"type": "out", "action": "ACCEPT", "enable": 1, "proto": "udp", "dport": "53", "dest": "10.0.0.2,10.0.0.3"},
		obj{"type": "out", "action": "ACCEPT", "enable": 0, "proto": "tcp", "dport": "443"},
		obj{"type": "out", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "5432", "dest": "+friends"},
		obj{"type": "out", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "80:90", "iface": "net1"},
		obj{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "80"},
		obj{"type": "group", "action": "watch", "enable": 1})
	to := func(ip, proto string, port int) Packet {
		return Packet{From: "10.0.0.10", To: ip, Proto: proto, Port: port}
	}
	says(t, c, "a name server", All, to("10.0.0.3", "udp", 53))
	says(t, c, "another name server", None, to("10.0.0.4", "udp", 53))
	says(t, c, "what a rule allows that is off", None, to("1.1.1.1", "tcp", 443))
	says(t, c, "a set of the guest", All, to("10.0.5.9", "tcp", 5432))
	says(t, c, "outside the set of the guest", None, to("10.0.6.9", "tcp", 5432))
	says(t, c, "a rule for another card and one for what comes in", None, to("1.1.1.1", "tcp", 80))
	says(t, c, "what a group allows", All, to("1.1.1.1", "udp", 514))
	says(t, c, "a rule does not open the filter", None, Packet{From: "10.0.0.11", To: "10.0.0.3", Proto: "udp", Port: 53})
	says(t, c, "an answer", All, Packet{From: "10.0.0.10", To: "1.1.1.1", Proto: "tcp", Port: 50000, Known: true})
	says(t, c, "a question for a lease", All, lease)
	says(t, c, "ARP", All, arp("10.0.0.10"))
	says(t, c, "a question for a neighbor", All, Packet{From: webLink, To: "ff02::1:ff00:1", Proto: "ipv6-icmp", ICMP: "neighbor-solicitation"})
	says(t, c, "a ping", None, Packet{From: "10.0.0.10", To: "1.1.1.1", Proto: "icmp", ICMP: "echo-request"})
	if action, _ := c.Verdict(Packet{VMID: 100, From: "8.8.8.8", Proto: "tcp", Port: 80}); action != "ACCEPT" {
		t.Errorf("what comes in gets %s", action)
	}

	open["dhcp"], open["ndp"] = 0, 0
	c.Wall(100, open)
	says(t, c, "a question for a lease when that is off", None, lease)
	says(t, c, "a question for a neighbor when that is off", None, Packet{From: webLink, To: "ff02::1:ff00:1", Proto: "ipv6-icmp", ICMP: "neighbor-solicitation"})
	open["policy_out"] = "ACCEPT"
	c.Wall(100, open)
	// Off means “no exception” in the older one and “refused” in the newer one.
	says(t, c, "a question for a lease when that is off and the rest is open", Firewalls{Early: true, Older: true}, lease)
}

func spoofEmptyMachine(t *testing.T) {
	c := street(t)
	form := []string{"vmid", "200", "name", "new", "memory", "512", "scsi0", "disks:8,ssd=1", "net0", "virtio,bridge=vmbr0,firewall=1", "ide2", "disks:cloudinit", "net1", "virtio=BC:24:11:AA:BB:CC,bridge=vmbr0"}
	task := does(t, c, "POST", "/nodes/pve1/qemu", form...).(string)
	if !strings.Contains(task, ":qmcreate:200:") {
		t.Errorf("the task is %s", task)
	}
	config := does(t, c, "GET", "/nodes/pve1/qemu/200/config").(obj)
	mac, _, _ := strings.Cut(strings.TrimPrefix(config["net0"].(string), "virtio="), ",")
	if !strings.HasPrefix(mac, "BC:24:11:") || config["net0"] != "virtio="+mac+",bridge=vmbr0,firewall=1" || config["net1"] != form[len(form)-1] {
		t.Errorf("the cards are %v and %v", config["net0"], config["net1"])
	}
	if id, _ := config["smbios1"].(string); !strings.HasPrefix(id, "uuid=") {
		t.Errorf("it has no identity: %v", config)
	}
	if config["scsi0"] != "disks:vm-200-disk-0,size=8G,ssd=1" || config["ide2"] != "disks:vm-200-cloudinit,media=cdrom" || config["name"] != "new" || config["lock"] != nil || config["vmid"] != nil {
		t.Errorf("its configuration is %v", config)
	}
	if g := c.Guest(200); g.Status != "stopped" {
		t.Errorf("it is %s", g.Status)
	}
	if fmt.Sprint(asForm([]byte(`{"vmid": 100, "onboot": true, "name": "x", "cores": null}`))) != "map[name:[x] onboot:[1] vmid:[100]]" {
		t.Error("JSON is not read as Proxmox does")
	}
	refuses(t, c, 500, "already exists", "POST", "/nodes/pve1/qemu", form...)
	refuses(t, c, 500, "pool 'acme' does not exist", "POST", "/nodes/pve1/qemu", "vmid", "203", "pool", "acme")
	form[1] = "201"
	does(t, c, "POST", "/nodes/pve1/qemu", append(form, "start", "1")...)
	if g := c.Guest(201); g.Status != "running" || g.Config["start"] != nil || g.Config["smbios1"] == config["smbios1"] {
		t.Errorf("the second one is %v", g)
	}

	// Its task may take a while. Until then the number is taken and locked.
	wait := make(chan struct{})
	c.Trouble = func(method, path string, _ url.Values) *Trouble {
		if method == "POST" && strings.HasSuffix(path, "/qemu") {
			return &Trouble{Until: wait, Exit: "no space left"}
		}
		return nil
	}
	form[1] = "202"
	does(t, c, "POST", "/nodes/pve1/qemu", form...)
	if g := c.Guest(202); g == nil || g.Config["lock"] != "create" {
		t.Errorf("while it is made it is %v", g)
	}
	close(wait)
	for range 500 {
		if c.Guest(202) == nil {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Error("a machine that could not be made is still there")
}

// Who asks whether a guest was started after a change needs its real uptime.
func spoofUptime(t *testing.T) {
	c := street(t)
	c.Put(102, Guest{Kind: "qemu", Status: "stopped", Config: obj{}})
	up := func(vmid int) (listed, own float64) {
		for _, row := range does(t, c, "GET", "/cluster/resources", "type", "vm").([]any) {
			if row.(obj)["vmid"] == float64(vmid) {
				listed = row.(obj)["uptime"].(float64)
			}
		}
		own, _ = does(t, c, "GET", fmt.Sprintf("/nodes/pve1/%s/%d/status/current", c.Guest(vmid).Kind, vmid)).(obj)["uptime"].(float64)
		return listed, own
	}
	is := func(vmid, from, to int) {
		t.Helper()
		listed, own := up(vmid)
		if listed != own || int(own) < from || int(own) > to {
			t.Errorf("guest %d is up for %v and %v seconds, want %d to %d", vmid, listed, own, from, to)
		}
	}
	is(100, 600, 600)
	is(102, 0, 0)
	c.Change(100, func(g *Guest) { g.Since = time.Now().Add(-time.Hour) })
	is(100, 3600, 3660)
	does(t, c, "POST", "/nodes/pve1/qemu/100/status/stop")
	is(100, 0, 0)
	does(t, c, "POST", "/nodes/pve1/qemu/100/status/start")
	is(100, 0, 60)
}

// A clone has the firewall of its source, also its sets.
func spoofCopy(t *testing.T) {
	c := street(t)
	c.Change(100, func(g *Guest) { g.Status = "stopped" })
	c.GuestSet(100, "ipfilter-net0", "[pc-wall]", "10.0.0.10")
	c.Change(100, func(g *Guest) { g.Config["smbios1"], g.Config["vmgenid"] = "uuid=aaaa,serial=x", "bbbb" })
	c.Change(101, func(g *Guest) { g.Status = "stopped" })
	does(t, c, "POST", "/nodes/pve1/qemu/100/clone", "newid", "300")
	if got := c.Sets(300)["ipfilter-net0 [pc-wall]"]; !slices.Equal(got, []string{"10.0.0.10"}) {
		t.Errorf("the copy has %q", c.Sets(300))
	}
	copied := c.Guest(300).Config
	other(t, "the card of a copy", copied["net0"], "virtio=", webMAC, ",bridge=vmbr0,firewall=1")
	if id, _ := copied["smbios1"].(string); !strings.HasPrefix(id, "uuid=") || strings.Contains(id, "aaaa") || !strings.HasSuffix(id, ",serial=x") || copied["vmgenid"] == "bbbb" {
		t.Errorf("the copy is still the one it was copied from: %v", copied)
	}
	does(t, c, "POST", "/nodes/pve1/lxc/101/clone", "newid", "301", "hostname", "db2")
	box := c.Guest(301).Config
	other(t, "the card of a copied container", box["net0"], "name=eth0,bridge=vmbr0,firewall=1,hwaddr=", dbMAC, ",ip=10.0.0.11/24,ip6=fd00::11/64")
	if box["smbios1"] != nil {
		t.Errorf("a container got an identifier: %v", box)
	}
	does(t, c, "POST", "/nodes/pve1/qemu/300/firewall/ipset/ipfilter-net0", "cidr", "10.0.0.30")
	if got := c.Sets(100)["ipfilter-net0 [pc-wall]"]; len(got) != 1 {
		t.Errorf("the source has %q now", got)
	}
	c.Drop(300)
	if got := c.Sets(300); len(got) != 0 {
		t.Errorf("a deleted guest still has %q", got)
	}
}

// other checks that a card is as before, but with another hardware address.
func other(t *testing.T, what string, card any, before, mac, after string) {
	t.Helper()
	line, _ := card.(string)
	now, isCard := strings.CutPrefix(line, before)
	now, ends := strings.CutSuffix(now, after)
	if !isCard || !ends || len(now) != len(mac) || !strings.HasPrefix(now, "BC:24:11:") || now == mac {
		t.Errorf("%s is %q, want %s<another one>%s", what, line, before, after)
	}
}

// A backup has the firewall of its guest too. A restore keeps the hardware
// addresses and the identifier, unless it is told to make new ones.
func spoofBackup(t *testing.T) {
	c := New(t, "pve1", map[string]*Vault{"vault": {}})
	c.Put(100, Guest{Kind: "qemu", Config: obj{"smbios1": "uuid=aaaa", "scsi0": "disks:vm-100-disk-0,size=4G", "net0": "virtio=" + webMAC + ",bridge=front,firewall=1"}})
	c.Put(101, Guest{Kind: "lxc", Config: obj{"rootfs": "disks:vm-101-disk-0,size=4G", "net0": "name=eth0,bridge=front,hwaddr=" + dbMAC + ",ip=10.0.0.11/24"}})
	c.Wall(100, obj{"enable": 1}, obj{"type": "in", "action": "ACCEPT", "enable": 1})
	c.GuestSet(100, "ipfilter-net0", "[pc-wall]", "10.0.0.10")
	does(t, c, "POST", "/nodes/pve1/vzdump", "vmid", "100", "storage", "vault")
	names := map[string]string{"qemu": "vault:" + c.vaults["vault"].Archives()[0].Name, "lxc": c.BackUp(101, "vault")}
	c.GuestSet(100, "ipfilter-net0", "[pc-wall]", "10.0.0.99")
	does(t, c, "POST", "/nodes/pve1/qemu", "vmid", "300", "archive", names["qemu"], "storage", "disks")
	does(t, c, "POST", "/nodes/pve1/qemu", "vmid", "301", "archive", names["qemu"], "storage", "disks", "unique", "1", "start", "1", "force", "0")
	for _, vmid := range []int{300, 301} {
		if got := c.Sets(vmid)["ipfilter-net0 [pc-wall]"]; !slices.Equal(got, []string{"10.0.0.10"}) || fmt.Sprint(c.WallOptions(vmid)) != "map[enable:1]" || len(c.Rules(vmid)) != 1 {
			t.Errorf("guest %d has %q, %v and %q", vmid, c.Sets(vmid), c.WallOptions(vmid), c.Rules(vmid))
		}
	}
	same, fresh := c.Guest(300), c.Guest(301)
	if same.Config["net0"] != "virtio="+webMAC+",bridge=front,firewall=1" || same.Config["smbios1"] != "uuid=aaaa" || same.Status != "stopped" {
		t.Errorf("the restored machine is %v", same)
	}
	other(t, "a new card", fresh.Config["net0"], "virtio=", webMAC, ",bridge=front,firewall=1")
	if fresh.Config["smbios1"] == "uuid=aaaa" || fresh.Status != "running" || fresh.Config["start"] != nil || fresh.Config["force"] != nil {
		t.Errorf("the machine with new addresses is %v", fresh)
	}
	does(t, c, "POST", "/nodes/pve1/lxc", "vmid", "302", "ostemplate", names["lxc"], "restore", "1", "storage", "disks", "unique", "1")
	other(t, "the card of a container", c.Guest(302).Config["net0"], "name=eth0,bridge=front,hwaddr=", dbMAC, ",ip=10.0.0.11/24")
	if got := c.Sets(302); len(got) != 0 {
		t.Errorf("a container without a firewall got %q", got)
	}
}

// A card without a hardware address gets one, also in a change. A machine that
// cannot change its cards while it runs has the change after its next start.
func spoofNewCard(t *testing.T) {
	c := street(t)
	does(t, c, "PUT", "/nodes/pve1/qemu/100/config", "net2", "virtio,bridge=front")
	other(t, "a new card", c.Guest(100).Config["net2"], "virtio=", webMAC, ",bridge=front")
	does(t, c, "PUT", "/nodes/pve1/lxc/101/config", "net1", "name=eth1,bridge=front")
	other(t, "a new card of a container", c.Guest(101).Config["net1"], "name=eth1,bridge=front,hwaddr=", dbMAC, "")

	c.GuestSet(100, "ipfilter-net1", "", "10.0.0.10")
	c.Change(100, func(g *Guest) { g.Fixed = true })
	const config = "/nodes/pve1/qemu/100/config"
	does(t, c, "PUT", config, "net1", "virtio=BC:24:11:00:01:01,bridge=vmbr1,firewall=1", "name", "web")
	now, next := does(t, c, "GET", config, "current", "1").(obj), does(t, c, "GET", config).(obj)
	if strings.Contains(now["net1"].(string), "firewall") || !strings.Contains(next["net1"].(string), "firewall=1") {
		t.Errorf("it runs with %v, and then with %v", now["net1"], next["net1"])
	}
	foreign := Packet{Card: "net1", From: "10.0.0.66", To: "1.1.1.1", Proto: "tcp", Port: 443}
	says(t, c, "a card that waits for its filter", All, foreign)
	does(t, c, "POST", "/nodes/pve1/qemu/100/status/stop")
	does(t, c, "POST", "/nodes/pve1/qemu/100/status/start")
	says(t, c, "a card that has its filter", None, foreign)
	if now := does(t, c, "GET", config, "current", "1").(obj); now["net1"] != next["net1"] {
		t.Errorf("after the start it runs with %v", now["net1"])
	}
}

// Tenants see the guests in the pools of their virtual datacenters.
func spoofPool(t *testing.T) {
	c := street(t)
	c.Pools("acme")
	does(t, c, "POST", "/nodes/pve1/qemu", "vmid", "200", "pool", "acme")
	does(t, c, "POST", "/nodes/pve1/qemu/200/clone", "newid", "201", "pool", "acme")
	c.Change(101, func(g *Guest) { g.Pool = "acme" })
	members := []string{}
	for _, m := range does(t, c, "GET", "/pools/acme").(obj)["members"].([]any) {
		members = append(members, fmt.Sprint(m.(obj)["id"]))
	}
	if !slices.Equal(members, []string{"lxc/101", "qemu/200", "qemu/201"}) {
		t.Errorf("the pool has %q", members)
	}
	refuses(t, c, 500, "pool 'beta' does not exist", "GET", "/pools/beta")
	refuses(t, c, 500, "pool 'beta' does not exist", "POST", "/nodes/pve1/qemu/200/clone", "newid", "202", "pool", "beta")
	in := map[any]any{}
	for _, row := range does(t, c, "GET", "/cluster/resources", "type", "vm").([]any) {
		in[row.(obj)["vmid"]] = row.(obj)["pool"]
	}
	if fmt.Sprint(in) != "map[100:<nil> 101:acme 200:acme 201:acme]" {
		t.Errorf("the pools of the guests are %v", in)
	}
}

// A container from a template, and a machine whose disk comes from an image.
func spoofMade(t *testing.T) {
	c := street(t)
	does(t, c, "POST", "/nodes/pve1/lxc", "vmid", "200", "ostemplate", "local:vztmpl/debian-13.tar.zst", "hostname", "new", "rootfs", "disks:8", "net0", "name=eth0,bridge=front,ip=10.0.0.9/28", "start", "1")
	box := c.Guest(200)
	other(t, "the card of a new container", box.Config["net0"], "name=eth0,bridge=front,ip=10.0.0.9/28,hwaddr=", dbMAC, "")
	if box.Kind != "lxc" || box.Status != "running" || box.Config["rootfs"] != "disks:vm-200-disk-0,size=8G" || box.Config["ostemplate"] != nil || box.Config["smbios1"] != nil {
		t.Errorf("the new container is %v", box)
	}
	c.Library("files", "import/x.qcow2")
	refuses(t, c, 500, "files:import/y.qcow2", "POST", "/nodes/pve1/qemu", "vmid", "201", "scsi0", "disks:0,import-from=files:import/y.qcow2")
	does(t, c, "POST", "/nodes/pve1/qemu", "vmid", "201", "scsi0", "disks:0,import-from=files:import/x.qcow2")
	if disk := c.Guest(201).Config["scsi0"]; disk != "disks:vm-201-disk-0,size=2G" {
		t.Errorf("the disk from an image is %v", disk)
	}
	does(t, c, "PUT", "/nodes/pve1/qemu/201/resize", "disk", "scsi0", "size", "20G")
	if disk := c.Guest(201).Config["scsi0"]; disk != "disks:vm-201-disk-0,size=20G" {
		t.Errorf("the larger disk is %v", disk)
	}
	// High availability starts what it gets.
	does(t, c, "POST", "/cluster/ha/resources", "sid", "vm:201", "state", "started")
	if g := c.Guest(201); g.Status != "running" || c.HA("vm:201") != "started" {
		t.Errorf("under high availability it is %s and %s", g.Status, c.HA("vm:201"))
	}
	if shared := does(t, c, "GET", "/storage/disks").(obj)["shared"]; shared != 0.0 {
		t.Errorf("a local storage is shared: %v", shared)
	}
	c.Shared()
	if shared := does(t, c, "GET", "/storage/disks").(obj)["shared"]; shared != 1.0 {
		t.Errorf("a shared storage is not: %v", shared)
	}
	if rows := does(t, c, "GET", "/nodes/pve1/storage/files/content").([]any); len(rows) != 1 || rows[0].(obj)["volid"] != "files:import/x.qcow2" || rows[0].(obj)["content"] != "import" {
		t.Errorf("the storage has %v", rows)
	}
}

// Proxmox does not give back each comment as it was sent. These pairs are from its own
// parser, src/PVE/Firewall.pm of pve-firewall 6.0.9.
func TestComments(t *testing.T) {
	c := street(t)
	const at, rules = "/nodes/pve1/qemu/100/firewall", "/nodes/pve1/qemu/100/firewall/rules"
	for sent, want := range map[string]string{
		"plain": "plain", "café": "café", "déjà vu": "déjà vu", "déjà": "déj\uFFFD", "Š": "\uFFFD", "СССР": "ССС\uFFFD", "†": "\uFFFD", "end \t": "end",
	} {
		does(t, c, "POST", rules, "type", "out", "action", "ACCEPT", "comment", sent)
		if got := does(t, c, "GET", rules).([]any)[0].(obj)["comment"]; got != want {
			t.Errorf("a rule with %q comes back with %q, want %q", sent, got, want)
		}
		does(t, c, "POST", at+"/ipset", "name", "one", "comment", sent)
		if got := does(t, c, "GET", at+"/ipset").([]any)[0].(obj)["comment"]; got != want {
			t.Errorf("a set with %q comes back with %q, want %q", sent, got, want)
		}
		does(t, c, "POST", at+"/ipset/one", "cidr", "10.0.0.1", "comment", sent)
		if got := does(t, c, "GET", at+"/ipset/one").([]any)[0].(obj)["comment"]; got != want {
			t.Errorf("an entry with %q comes back with %q, want %q", sent, got, want)
		}
		does(t, c, "DELETE", at+"/ipset/one", "force", "1")
	}
}

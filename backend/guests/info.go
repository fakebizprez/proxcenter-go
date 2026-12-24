package guests

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

type system struct {
	Type    string `json:"type"` // "linux", "windows" or "other"
	Name    any    `json:"name"`
	Version any    `json:"version"`
	Kernel  any    `json:"kernel"`
}

type usage struct {
	Used  float64 `json:"used"`
	Total float64 `json:"total"`
}

type info struct {
	IP     string  `json:"ip,omitempty"`
	Uptime any     `json:"uptime,omitempty"`
	Status any     `json:"status,omitempty"`
	PID    any     `json:"pid,omitempty"`
	System *system `json:"osInfo,omitempty"`
	Disk   *usage  `json:"diskUsage,omitempty"`
}

// info answers GET guest: the address, system and disk use of a running guest.
// What cannot be read is left out.
func (a *agents) info(c *api.Call) error {
	g := fromPath(c)
	conn, err := g.allowed(c, "vm.view")
	if err != nil {
		return err
	}
	now, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/status/current"))
	if err != nil {
		c.Log.Warn("cannot read the state of a guest", "connection", g.conn, "vmid", g.vmid, "error", err)
	}
	out := info{Uptime: now["uptime"], Status: now["status"], PID: now["pid"]}
	running := now["status"] == "running"
	switch {
	case g.kind == "lxc":
		g.inspectContainer(c, conn, running, &out)
	case running:
		uptime, known := now["uptime"].(float64)
		a.inspect(c, conn, g, known && uptime < 120, &out)
	}
	return c.JSON(http.StatusOK, body(out))
}

// inspect asks the agent of a virtual machine. The network comes first and
// alone: when that fails, there is no agent to ask the rest.
func (a *agents) inspect(c *api.Call, conn proxmox.Connection, g guest, booting bool, out *info) {
	var cards []object
	err := a.result(c.Context(), c.Proxmox, conn, g, "network-get-interfaces", !booting, time.Time{}, &cards)
	var refused *proxmox.StatusError
	var lost *proxmox.ConnError
	if errors.Is(err, errQuiet) || errors.As(err, &refused) || errors.As(err, &lost) {
		return
	}
	out.IP = firstAddress(cards)
	var wg sync.WaitGroup
	wg.Go(func() {
		var o object
		if a.result(c.Context(), c.Proxmox, conn, g, "get-osinfo", false, time.Time{}, &o) == nil {
			out.System = systemOf(o)
		}
	})
	wg.Go(func() {
		var disks []object
		if a.result(c.Context(), c.Proxmox, conn, g, "get-fsinfo", false, time.Time{}, &disks) == nil {
			out.Disk = diskUse(disks)
		}
	})
	wg.Wait()
}

// firstAddress returns the first IPv4 address that is not a loopback one.
func firstAddress(cards []object) string {
	for _, card := range cards {
		list, _ := card["ip-addresses"].([]any)
		for _, v := range list {
			address, _ := v.(map[string]any)
			ip := loose.Text(address["ip-address"])
			if address["ip-address-type"] == "ipv4" && !strings.HasPrefix(ip, "127.") {
				return ip
			}
		}
	}
	return ""
}

var linuxNames = []string{"debian", "ubuntu", "centos", "rhel", "fedora", "alpine", "arch", "opensuse", "suse", "mint", "manjaro", "rocky", "alma", "oracle", "gentoo", "slackware", "nixos"}

func systemOf(o object) *system {
	first := func(names ...string) any {
		for _, name := range names {
			if v := o[name]; loose.Truthy(v) {
				return v
			}
		}
		return nil
	}
	if first("id", "name", "pretty-name") == nil {
		return nil
	}
	s := &system{Type: "other", Name: first("pretty-name", "name"), Version: first("version", "version-id"), Kernel: first("kernel-release")}
	id, name := strings.ToLower(loose.Text(o["id"])), strings.ToLower(loose.Text(o["name"]))
	switch {
	case id == "mswindows" || strings.Contains(name, "windows"):
		s.Type = "windows"
	case strings.Contains(name, "linux") || slices.ContainsFunc(linuxNames, func(l string) bool { return strings.Contains(id, l) || strings.Contains(name, l) }):
		s.Type = "linux"
	}
	return s
}

// These are not on the disks of the guest. A dataset of the host, for one,
// reports the size of the whole pool.
var (
	virtualFiles = []string{"tmpfs", "devtmpfs", "sysfs", "proc", "devpts", "securityfs", "cgroup", "cgroup2", "pstore", "efivarfs", "bpf", "debugfs",
		"tracefs", "hugetlbfs", "mqueue", "fusectl", "configfs", "overlay", "squashfs", "ramfs", "autofs",
		"nfs", "nfs4", "cifs", "smbfs", "9p", "fuse.sshfs", "fuse.gvfsd-fuse", "virtiofs"}
	windowsFiles = []string{"ntfs", "refs", "fat32", "fat16", "exfat", "fat"}
)

// diskUse adds up the file systems on real disks, or all but the virtual ones
// when the agent does not say which disk they are on.
func diskUse(all []object) *usage {
	var real, sure usage
	for _, fs := range all {
		kind, total := strings.ToLower(loose.Text(fs["type"])), number(fs["total-bytes"])
		if total <= 0 || slices.Contains(virtualFiles, kind) {
			continue
		}
		used := number(fs["used-bytes"])
		real.Total, real.Used = real.Total+total, real.Used+used
		if on, _ := fs["disk"].([]any); len(on) > 0 || slices.Contains(windowsFiles, kind) {
			sure.Total, sure.Used = sure.Total+total, sure.Used+used
		}
	}
	switch {
	case sure.Total > 0:
		return &sure
	case real.Total > 0:
		return &real
	}
	return nil
}

var (
	fixedAddress  = regexp.MustCompile(`ip=([^,/]+)`)
	linuxTypes    = []string{"debian", "ubuntu", "centos", "fedora", "archlinux", "alpine", "gentoo", "nixos", "opensuse"}
	containerCard = regexp.MustCompile(`^net`)
)

// inspectContainer reads the address a container has now, or else the fixed one
// in its configuration.
func (g guest) inspectContainer(c *api.Call, conn proxmox.Connection, running bool, out *info) {
	config, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/config"))
	if err != nil {
		return
	}
	if running {
		cards, _ := proxmox.Get[[]object](c.Context(), c.Proxmox, conn, g.path("/interfaces"))
		out.IP = liveContainerAddress(cards)
		for _, key := range sortedKeys(config) {
			if m := fixedAddress.FindStringSubmatch(loose.Text(config[key])); out.IP == "" && containerCard.MatchString(key) && m != nil && m[1] != "dhcp" {
				out.IP = m[1]
			}
		}
	}
	out.System = containerSystem(config)
}

func containerSystem(config object) *system {
	kind := loose.Text(config["ostype"])
	if kind == "" {
		return nil
	}
	s := &system{Type: "other", Name: strings.ToUpper(kind[:1]) + kind[1:]}
	if slices.Contains(linuxTypes, kind) {
		s.Type = "linux"
	}
	return s
}

// liveContainerAddress returns the first address that is not the loopback one.
func liveContainerAddress(cards []object) string {
	for _, card := range cards {
		if address := loose.Text(card["inet"]); address != "" && card["name"] != "lo" {
			ip, _, _ := strings.Cut(address, "/")
			return ip
		}
	}
	return ""
}

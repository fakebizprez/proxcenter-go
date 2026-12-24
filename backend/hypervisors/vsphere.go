package hypervisors

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// vmSummary is a machine in the list of a host.
type vmSummary struct {
	ID, Name, Power           string
	GuestID, GuestOS          string
	CPUs, MemoryMB            int64
	Committed, Uncommitted    int64
	Host                      string
	ToolsStatus, ToolsRunning string
}

// list returns every machine below the root folder, templates too.
func (v *VSphere) list(ctx context.Context) ([]vmSummary, error) {
	text, err := v.call(ctx, soapTimeout, `<urn:CreateContainerView><urn:_this type="ViewManager">ViewManager</urn:_this><urn:container type="Folder">`+v.folders+`</urn:container><urn:type>VirtualMachine</urn:type><urn:recursive>true</urn:recursive></urn:CreateContainerView>`)
	if err != nil {
		return nil, err
	}
	view := first(`<returnval type="ContainerView">([^<]+)</returnval>`, text)
	if view == "" {
		return nil, nil
	}
	defer func() {
		_, _ = v.call(context.WithoutCancel(ctx), 10*time.Second, `<urn:DestroyView><urn:_this type="ContainerView">`+view+`</urn:_this></urn:DestroyView>`)
	}()
	ask := v.read("VirtualMachine", []string{"name", "runtime.powerState", "config.guestId", "config.guestFullName", "config.hardware.numCPU", "config.hardware.memoryMB", "config.template",
		"storage.perDatastoreUsage", "runtime.host", "guest.toolsStatus", "guest.toolsRunningStatus", "summary.guest.toolsStatus", "summary.guest.toolsRunningStatus"})
	ask = strings.Replace(ask, `</urn:propSet></urn:specSet>`, `</urn:propSet><urn:objectSet><urn:obj type="ContainerView">`+view+`</urn:obj><urn:skip>true</urn:skip><urn:selectSet xsi:type="urn:TraversalSpec" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><urn:name>traverseEntities</urn:name><urn:type>ContainerView</urn:type><urn:path>view</urn:path><urn:skip>false</urn:skip></urn:selectSet></urn:objectSet></urn:specSet>`, 1)
	if text, err = v.all(ctx, ask); err != nil {
		return nil, err
	}
	var out []vmSummary
	for _, block := range objects(text) {
		id := first(`<obj type="VirtualMachine">([^<]+)</obj>`, block)
		if id == "" {
			continue
		}
		p := each(block)
		usage := p["storage.perDatastoreUsage"].text
		vm := vmSummary{
			ID: id, Name: unescape(p["name"].text), Power: p["runtime.powerState"].text,
			GuestID: unescape(p["config.guestId"].text), GuestOS: unescape(p["config.guestFullName"].text),
			CPUs: leading(p["config.hardware.numCPU"].text), MemoryMB: leading(p["config.hardware.memoryMB"].text),
			Committed: leading(first(`<committed>(\d+)</committed>`, usage)), Uncommitted: leading(first(`<uncommitted>(\d+)</uncommitted>`, usage)),
			Host:         p["runtime.host"].text,
			ToolsStatus:  either(p["guest.toolsStatus"].text, p["summary.guest.toolsStatus"].text),
			ToolsRunning: either(p["guest.toolsRunningStatus"].text, p["summary.guest.toolsRunningStatus"].text),
		}
		vm.Name = either(vm.Name, id)
		out = append(out, vm)
	}
	return out, nil
}

func either(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// batch reads properties of several objects of a type or its subtypes.
func (v *VSphere) batch(ctx context.Context, kind string, ids []string, paths ...string) (map[string]map[string]value, error) {
	out := map[string]map[string]value{}
	if ids = unique(ids); len(ids) == 0 {
		return out, nil
	}
	text, err := v.call(ctx, soapTimeout, strings.ReplaceAll(v.read(kind, paths, ids...), "<urn:skip>false</urn:skip>", ""))
	if err != nil {
		return nil, err
	}
	for _, block := range objects(text) {
		if id := strings.TrimSpace(first(`<obj\b[^>]*>([^<]+)</obj>`, block)); id != "" {
			out[id] = each(block)
		}
	}
	return out, nil
}

// hostPath is where a host stands in the inventory of a vCenter.
type hostPath struct {
	Datacenter, Cluster, Host string
	Status                    string // "ok", "warn", "crit" or "unknown"
	Connection, Power         string
}

// hostPaths finds hosts in a vCenter: host, cluster, folder, datacenter. A
// host whose way up is not found is left out.
func (v *VSphere) hostPaths(ctx context.Context, ids []string) (map[string]hostPath, error) {
	out := map[string]hostPath{}
	ids = slices.DeleteFunc(unique(ids), func(id string) bool { return id == "ha-host" })
	if !v.VCenter || len(ids) == 0 {
		return out, nil
	}
	up := func(of map[string]map[string]value, order []string, kind string) (parents []string) {
		for _, id := range order {
			if p := of[id]["parent"]; p.text != "" && (kind == "" || p.kind == kind) {
				parents = append(parents, p.text)
			}
		}
		return unique(parents)
	}
	hosts, err := v.batch(ctx, "HostSystem", ids, "name", "parent", "runtime.connectionState", "runtime.powerState")
	if err != nil {
		return nil, err
	}
	parentIDs := up(hosts, ids, "")
	parents, err := v.batch(ctx, "ComputeResource", parentIDs, "name", "parent")
	if err != nil {
		return nil, err
	}
	folderIDs := up(parents, parentIDs, "")
	folders, err := v.batch(ctx, "Folder", folderIDs, "parent")
	if err != nil {
		return nil, err
	}
	centers, err := v.batch(ctx, "Datacenter", up(folders, folderIDs, "Datacenter"), "name")
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		h := hosts[id]
		parent := h["parent"]
		folder := folders[parents[parent.text]["parent"].text]["parent"]
		p := hostPath{Host: h["name"].text, Connection: h["runtime.connectionState"].text, Power: h["runtime.powerState"].text}
		if folder.kind == "Datacenter" {
			p.Datacenter = centers[folder.text]["name"].text
		}
		if p.Host == "" || p.Datacenter == "" || parent.kind == "" {
			continue
		}
		if parent.kind == "ClusterComputeResource" {
			p.Cluster = parents[parent.text]["name"].text
		}
		switch {
		case p.Connection == "" && p.Power == "":
			p.Status = "unknown"
		case p.Connection == "disconnected" || p.Power == "poweredOff":
			p.Status = "crit"
		case p.Connection == "connected" && p.Power == "poweredOn":
			p.Status = "ok"
		default:
			p.Status = "warn"
		}
		out[id] = p
	}
	return out, nil
}

func (p hostPath) add(to object) {
	some(to, "vcenterDatacenter", p.Datacenter)
	some(to, "vcenterCluster", p.Cluster)
	some(to, "vcenterHost", p.Host)
	some(to, "vcenterHostStatus", p.Status)
	some(to, "vcenterHostConnectionState", p.Connection)
	some(to, "vcenterHostPowerState", p.Power)
}

// guest is what vSphere knows about the system of a machine.
type guest struct {
	ID, OS   string
	Detailed string // "distroName='AlmaLinux' distroVersion='10.1'"
}

var elFamily = regexp.MustCompile(`(?i)red hat enterprise linux|\brhel\b|almalinux|alma linux|rocky linux|centos stream|oracle linux`)

// el10 reports whether this is a RHEL 10 or a rebuild, which needs a CPU type
// of x86-64-v3. AlmaLinux also ships a build for x86-64-v2, which does not.
func (g guest) el10() bool {
	if g.Detailed != "" {
		detail := func(key string) string { return first(key+`='([^']*)'`, g.Detailed) }
		kernel := detail("kernelVersion")
		if pattern(`x86_64_v2\b`).MatchString(kernel) {
			return false
		}
		major, _, _ := strings.Cut(detail("distroVersion"), ".")
		if elFamily.MatchString(detail("distroName")+" "+detail("prettyName")) && major != "" {
			return major == "10"
		}
		if strings.Contains(kernel, ".el10") {
			return true
		}
	}
	return pattern(`(?i)^(rhel|centos|almalinux|rockylinux|oraclelinux)10_64Guest$`).MatchString(g.ID) ||
		elFamily.MatchString(g.OS) && pattern(`(^|[^\d.])10(\.\d+)?([^\d.]|$)`).MatchString(pattern(`(?i)\(64-bit\)`).ReplaceAllString(g.OS, ""))
}

// guests asks what the guests themselves told vSphere. It is only a hint, so a
// failure gives what is known.
func (v *VSphere) guests(ctx context.Context, ids ...string) map[string]guest {
	out := map[string]guest{}
	ids = slices.DeleteFunc(unique(ids), func(id string) bool { return !pattern(`^[A-Za-z0-9_-]+$`).MatchString(id) })
	if len(ids) == 0 {
		return out
	}
	// Hosts before 8.0 U2 refuse the whole request because of the last one.
	paths := []string{"guest.guestId", "guest.guestFullName", "config.extraConfig", "guest.guestDetailedData"}
	text, err := v.all(ctx, v.read("VirtualMachine", paths, ids...))
	if err != nil {
		text, _ = v.all(ctx, v.read("VirtualMachine", paths[:3], ids...))
	}
	for _, block := range objects(text) {
		id := first(`<obj type="VirtualMachine">([^<]+)</obj>`, block)
		if id == "" {
			continue
		}
		get := func(name string) string {
			return unescape(first(`<name>`+regexp.QuoteMeta(name)+`</name>\s*<val[^>]*>([\s\S]*?)</val>`, block))
		}
		out[id] = guest{get("guest.guestId"), get("guest.guestFullName"), either(get("guest.guestDetailedData"),
			unescape(first(`<key>guestInfo\.detailed\.data</key>\s*<value[^>]*>([^<]*)</value>`, block)))}
	}
	return out
}

// NIC is a network adapter of a machine, in the order vSphere numbers them.
type NIC struct {
	Label     string `json:"label"`
	Type      string `json:"type"`
	MAC       string `json:"macAddress"`
	Network   string `json:"network"`
	Slot      int64  `json:"pciSlot,omitempty"`
	PortGroup string `json:"portgroupKey,omitempty"` // on a distributed switch
}

const nicTypes = `Vmxnet3Vrdma|Vmxnet3|Vmxnet2|Vmxnet|E1000e|E1000|PCNet32|SriovEthernetCard`

func parseNICs(hardware string) []NIC {
	out := []NIC{}
	for _, d := range devices(hardware, nicTypes) {
		out = append(out, NIC{
			Label: unescape(tag("label", d[1])), Type: d[0], MAC: tag("macAddress", d[1]), Network: unescape(tag("summary", d[1])),
			Slot: leading(first(`<pciSlotNumber>(\d+)</pciSlotNumber>`, d[1])), PortGroup: unescape(tag("portgroupKey", d[1])),
		})
	}
	return out
}

// nameNICs gives adapters on a distributed switch the name of their port group,
// because their own text names only the switch. It leaves that when the lookup
// fails.
func (v *VSphere) nameNICs(ctx context.Context, nics []*NIC) {
	var keys []string
	for _, n := range nics {
		if MOID.MatchString(n.PortGroup) {
			keys = append(keys, n.PortGroup)
		}
	}
	if len(keys) == 0 {
		return
	}
	text, err := v.all(ctx, v.read("DistributedVirtualPortgroup", []string{"name"}, unique(keys)...))
	if err != nil {
		return
	}
	names := map[string]string{}
	for _, block := range objects(text) {
		names[first(`<obj type="DistributedVirtualPortgroup">([^<]+)</obj>`, block)] = unescape(first(`<name>name</name>\s*<val[^>]*>([^<]*)</val>`, block))
	}
	for _, n := range nics {
		if name := names[n.PortGroup]; n.PortGroup != "" && name != "" {
			n.Network = name
		}
	}
}

func pointers(nics []NIC) []*NIC {
	out := make([]*NIC, len(nics))
	for i := range nics {
		out[i] = &nics[i]
	}
	return out
}

// machineNICs reads the adapters of several machines. Those that do not answer
// are left out.
func (v *VSphere) machineNICs(ctx context.Context, ids []string) (map[string][]NIC, error) {
	text, err := v.all(ctx, v.read("VirtualMachine", []string{"config.hardware.device"}, unique(ids)...))
	if err != nil {
		return nil, err
	}
	out := map[string][]NIC{}
	var every []*NIC
	for _, block := range objects(text) {
		if id := first(`<obj type="VirtualMachine">([^<]+)</obj>`, block); id != "" {
			out[id] = parseNICs(block)
			every = append(every, pointers(out[id])...)
		}
	}
	v.nameNICs(ctx, every)
	return out, nil
}

// VMK is a VMkernel adapter of a host.
type VMK struct {
	Device    string   `json:"device"`
	Key       string   `json:"-"`
	Address   string   `json:"address"` // "" when it has no IPv4 address
	Mask      string   `json:"subnetMask,omitempty"`
	PortGroup string   `json:"portgroup,omitempty"`
	MTU       int64    `json:"mtu,omitempty"`
	Services  []string `json:"services"`
}

// CopyInterfaces are the adapters of the host a machine runs on. Default is
// the one vSphere sends disk data through when nobody chooses.
type CopyInterfaces struct {
	Host     string
	Manager  string // id of what changes their tags
	Adapters []VMK
	Default  string
}

// CopyInterfaces reads the adapters of the host a machine runs on.
func (v *VSphere) CopyInterfaces(ctx context.Context, vm string) (CopyInterfaces, error) {
	text, err := v.call(ctx, soapTimeout, v.read("VirtualMachine", []string{"runtime.host"}, vm))
	if err != nil {
		return CopyInterfaces{}, err
	}
	if strings.Contains(text, "ManagedObjectNotFound") {
		return CopyInterfaces{}, failed("VM not found on the VMware source")
	}
	id := strings.TrimSpace(prop(text, "runtime.host"))
	if id == "" {
		return CopyInterfaces{}, failed("vSphere did not report the host this VM runs on")
	}
	text, err = v.call(ctx, soapTimeout, v.read("HostSystem", []string{"name", "config.network.vnic", "config.virtualNicManagerInfo.netConfig", "configManager.virtualNicManager"}, id))
	if err != nil {
		return CopyInterfaces{}, err
	}
	if strings.Contains(text, "ManagedObjectNotFound") {
		return CopyInterfaces{}, failed("Host %s not found on the VMware source", id)
	}
	c := CopyInterfaces{
		Host: either(strings.TrimSpace(prop(text, "name")), id), Manager: strings.TrimSpace(prop(text, "configManager.virtualNicManager")),
		Adapters: parseVMKs(prop(text, "config.network.vnic"), prop(text, "config.virtualNicManagerInfo.netConfig")),
	}
	// A host nobody named says nothing with its name.
	if pattern(`(?i)^localhost(\.localdomain)?$`).MatchString(c.Host) {
		c.Host = host(v.URL)
	}
	c.Default = defaultAdapter(c.Adapters)
	return c, nil
}

func parseVMKs(adapters, selection string) []VMK {
	services := map[string][]string{} // by adapter
	for _, part := range pattern(`<VirtualNicManagerNetConfig[\s>]`).Split(selection, -1)[1:] {
		kind := tag("nicType", part)
		if kind == "" {
			continue
		}
		for _, m := range pattern(`<selectedVnic>([^<]+)</selectedVnic>`).FindAllStringSubmatch(part, -1) {
			key := strings.TrimPrefix(strings.TrimSpace(m[1]), kind+".")
			services[key] = append(services[key], kind)
		}
	}
	out := []VMK{}
	for _, part := range pattern(`<HostVirtualNic[\s>]`).Split(adapters, -1)[1:] {
		a := VMK{Device: tag("device", part), Key: tag("key", part), PortGroup: tag("portgroup", part), MTU: leading(tag("mtu", part))}
		if a.Device == "" {
			continue
		}
		a.Key = either(a.Key, "key-vim.host.VirtualNic-"+a.Device)
		ip := first(`<ip>([\s\S]*?)</ip>`, part)
		a.Address, a.Mask = tag("ipAddress", ip), tag("subnetMask", ip)
		if a.PortGroup == "" && strings.Contains(part, "<distributedVirtualPort>") {
			a.PortGroup = "distributed port"
		}
		a.Services = unique(append(slices.Clone(services[a.Key]), services[a.Device]...))
		if a.Services == nil {
			a.Services = []string{}
		}
		slices.SortFunc(a.Services, loose.Compare)
		out = append(out, a)
	}
	return out
}

func defaultAdapter(all []VMK) string {
	for _, service := range []string{"vSphereBackupNFC", "management", ""} {
		for _, a := range all {
			if a.Address != "" && (service == "" || slices.Contains(a.Services, service)) {
				return a.Device
			}
		}
	}
	return ""
}

// license reads the edition, and whether it lets the API change anything. It
// says no when it cannot tell.
func (v *VSphere) license(ctx context.Context) (edition string, full bool) {
	manager := "ha-license-manager"
	if v.VCenter {
		manager = "LicenseManager"
	}
	text, err := v.call(ctx, 10*time.Second, `<urn:RetrieveProperties><urn:_this type="PropertyCollector">`+v.props+`</urn:_this><urn:specSet><urn:propSet><urn:type>LicenseManager</urn:type><urn:pathSet>licenses</urn:pathSet></urn:propSet><urn:objectSet><urn:obj type="LicenseManager">`+manager+`</urn:obj></urn:objectSet></urn:specSet></urn:RetrieveProperties>`)
	if err != nil {
		return "unknown", false
	}
	edition = either(first(`<editionKey>([^<]+)</editionKey>`, text), "unknown")
	free := strings.Contains(text, "esxiFree") || strings.Contains(text, "esx.hypervisor")
	return edition, !free || strings.Contains(strings.ToLower(edition), "eval") || strings.Contains(text, ">Evaluation<")
}

// version returns the full name of the product.
func (v *VSphere) version(ctx context.Context) string {
	text, err := v.call(ctx, 10*time.Second, serviceContent)
	if err != nil {
		return ""
	}
	return tag("fullName", text)
}

func number(s string) int64 { n, _ := strconv.ParseInt(s, 10, 64); return n }

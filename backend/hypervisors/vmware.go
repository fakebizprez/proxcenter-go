package hypervisors

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// status is the state of a machine in the words of the interface. running and
// suspended are the words of the hypervisor.
func status(power, running, suspended string) string {
	switch power {
	case running:
		return "running"
	case suspended:
		return "suspended"
	}
	return "stopped"
}

// vsphere opens the connection in the path and signs in.
func vsphere(c *api.Call) (Source, *VSphere, error) {
	s, err := view(c, "vmware")
	if err != nil {
		return s, nil, err
	}
	v, err := DialVSphere(c.Context(), s)
	return s, v, err
}

func vmwareStatus(c *api.Call) error {
	s, v, err := vsphere(c)
	address := strings.TrimSuffix(s.BaseURL, "/")
	if err != nil {
		if strings.HasPrefix(err.Error(), loginFailed) {
			return c.JSON(http.StatusOK, object{"data": object{"status": "auth_error", "host": address, "warning": "Invalid credentials"}})
		}
		return answer(http.StatusBadGateway, err)
	}
	defer v.Close(c.Context())
	edition, full := v.license(c.Context())
	kind := "esxi"
	if v.VCenter {
		kind = "vcenter"
	}
	data := object{"status": "online", "host": address, "licenseEdition": edition, "licenseFull": full, "isVcenter": v.VCenter, "subType": kind}
	some(data, "version", v.version(c.Context()))
	return c.JSON(http.StatusOK, object{"data": data})
}

func vmwareList(c *api.Call) error {
	s, v, err := vsphere(c)
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	defer v.Close(c.Context())
	found, err := v.list(c.Context())
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	var hosts, family []string
	for _, vm := range found {
		hosts = append(hosts, vm.Host)
		if pattern(`(?i)rhel|centos|alma|rocky|oracle|red hat`).MatchString(vm.GuestID + " " + vm.GuestOS) {
			family = append(family, vm.ID)
		}
	}
	paths, err := v.hostPaths(c.Context(), hosts)
	if err != nil {
		// Without them the user types the place of the host by hand.
		c.Log.Warn("the hosts of a vCenter were not found", "connection", s.ID, "error", err)
	}
	reported := v.guests(c.Context(), family...)
	vms := []object{}
	for _, vm := range found {
		o := object{"vmid": vm.ID, "name": vm.Name, "status": status(vm.Power, "poweredOn", "suspended"), "power_state": vm.Power, "el10": isEL10(vm.GuestID, vm.GuestOS, reported[vm.ID])}
		some(o, "cpu", vm.CPUs)
		some(o, "memory_size_MiB", vm.MemoryMB)
		some(o, "guest_OS", vm.GuestOS)
		some(o, "committed", vm.Committed)
		some(o, "uncommitted", vm.Uncommitted)
		some(o, "toolsStatus", vm.ToolsStatus)
		some(o, "toolsRunningStatus", vm.ToolsRunning)
		paths[vm.Host].add(o)
		vms = append(vms, o)
	}
	return c.JSON(http.StatusOK, object{"data": object{"vms": vms, "connectionName": s.Name}})
}

// isEL10 judges the configured system together with what the guest reported.
func isEL10(id, os string, reported guest) bool {
	return guest{id, os, reported.Detailed}.el10() || guest{ID: reported.ID, OS: reported.OS}.el10()
}

func vmwareMachine(c *api.Call) error {
	s, err := view(c, "vmware")
	if err != nil {
		return err
	}
	id := c.Param("vmid")
	if !MOID.MatchString(id) {
		return api.Refuse(http.StatusNotFound, "VM not found")
	}
	v, err := DialVSphere(c.Context(), s)
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	defer v.Close(c.Context())
	text, err := v.call(c.Context(), soapTimeout, v.read("VirtualMachine", []string{"name", "config.guestFullName", "config.guestId", "config.hardware.numCPU", "config.hardware.numCoresPerSocket", "config.hardware.memoryMB",
		"config.version", "config.uuid", "config.firmware", "config.annotation", "guest.toolsStatus", "guest.toolsRunningStatus", "guest.ipAddress", "guest.hostName", "guest.guestFullName", "runtime.powerState", "runtime.bootTime",
		"runtime.maxCpuUsage", "runtime.maxMemoryUsage", "storage.perDatastoreUsage", "snapshot", "config.hardware.device", "runtime.host"}, id))
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	if strings.Contains(text, "ManagedObjectNotFound") {
		return api.Refuse(http.StatusNotFound, "VM not found")
	}
	get := func(name string) string { return prop(text, name) }
	hardware, usage := get("config.hardware.device"), get("storage.perDatastoreUsage")
	cpus, cores := leading(get("config.hardware.numCPU")), leading(get("config.hardware.numCoresPerSocket"))
	if cores == 0 {
		cores = 1
	}
	sockets := int64(1)
	if cpus > 0 && cores > 0 {
		sockets = (cpus + cores - 1) / cores
	}
	committed, uncommitted := number(first(`<committed>(\d+)</committed>`, usage)), number(first(`<uncommitted>(\d+)</uncommitted>`, usage))
	disks, networks := []object{}, []object{}
	for _, d := range devices(hardware, "Disk") {
		size := number(first(`<capacityInBytes>(\d+)</capacityInBytes>`, d[1]))
		if size == 0 {
			size = number(first(`<capacityInKB>(\d+)</capacityInKB>`, d[1])) * 1024
		}
		disks = append(disks, object{"label": tag("label", d[1]), "capacityBytes": size, "fileName": tag("fileName", d[1]), "thinProvisioned": strings.Contains(d[1], "<thinProvisioned>true</thinProvisioned>"),
			"diskMode": tag("diskMode", d[1]), "sharing": tag("sharing", d[1])})
	}
	for _, d := range devices(hardware, nicTypes) {
		networks = append(networks, object{"label": tag("label", d[1]), "macAddress": tag("macAddress", d[1]), "network": tag("summary", d[1]), "connected": !strings.Contains(d[1], "<connected>false</connected>")})
	}
	nics := parseNICs(hardware)
	v.nameNICs(c.Context(), pointers(nics))
	system := either(get("config.guestFullName"), get("guest.guestFullName"))
	data := object{
		"vmid": id, "name": either(get("name"), id), "guestOS": system,
		"numCPU": cpus, "numCoresPerSocket": cores, "sockets": sockets, "memoryMB": leading(get("config.hardware.memoryMB")),
		"vmxVersion": get("config.version"), "uuid": get("config.uuid"), "firmware": either(get("config.firmware"), "bios"), "annotation": get("config.annotation"),
		"toolsStatus": get("guest.toolsStatus"), "toolsRunningStatus": get("guest.toolsRunningStatus"), "ipAddress": get("guest.ipAddress"), "hostName": get("guest.hostName"),
		"powerState": get("runtime.powerState"), "status": status(get("runtime.powerState"), "poweredOn", "suspended"), "bootTime": get("runtime.bootTime"), "maxCpuUsage": leading(get("runtime.maxCpuUsage")),
		"committed": committed, "uncommitted": uncommitted, "provisioned": committed + uncommitted,
		"disks": disks, "networks": networks, "nics": nics, "hasVtpm": strings.Contains(hardware, `xsi:type="VirtualTPM"`),
		"snapshotCount": strings.Count(get("snapshot"), `<snapshot type="VirtualMachineSnapshot"`), "connectionId": s.ID, "connectionName": s.Name,
	}
	if at := get("runtime.host"); at != "" {
		paths, err := v.hostPaths(c.Context(), []string{at})
		if err != nil {
			c.Log.Warn("the host of a machine was not found", "connection", s.ID, "error", err)
		}
		paths[at].add(data)
	}
	data["el10"] = isEL10(get("config.guestId"), system, v.guests(c.Context(), id)[id])
	return c.JSON(http.StatusOK, object{"data": data})
}

func vmwareNetworks(c *api.Call) error {
	const most = 500 // machines in a batch
	if err := mayView(c); err != nil {
		return err
	}
	ids, ok := machineIDs(c, most)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "vmids must list between 1 and 500 VM ids")
	}
	s, err := opened(c, "vmware")
	if err != nil {
		return err
	}
	v, err := DialVSphere(c.Context(), s)
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	defer v.Close(c.Context())
	machines, err := v.machineNICs(c.Context(), ids)
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	counts := map[string]int{}
	for _, nics := range machines {
		var on []string
		for _, n := range nics {
			on = append(on, n.Network)
		}
		for _, name := range unique(on) {
			counts[name]++
		}
	}
	networks := []object{}
	for name, n := range counts {
		networks = append(networks, object{"name": name, "vmCount": n})
	}
	slices.SortFunc(networks, func(a, b object) int { return loose.Compare(a["name"].(string), b["name"].(string)) })
	return c.JSON(http.StatusOK, object{"data": object{"networks": networks, "vmsRead": len(machines)}})
}

func machineIDs(c *api.Call, most int) (ids []string, ok bool) {
	body, err := loose.ReadOr(c.R.Body)
	if err != nil {
		return nil, false
	}
	list, _ := body["vmids"].([]any)
	for _, v := range list {
		id, _ := v.(string)
		if !MOID.MatchString(id) {
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, len(ids) > 0 && len(ids) <= most
}

func vmwareCopyInterfaces(c *api.Call) error {
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	if infra.CheckMigration(c.Param("id")) != nil {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	if err := mayView(c); err != nil {
		return err
	}
	vm := c.Param("vmid")
	if !pattern(`^[A-Za-z0-9_-]{1,64}$`).MatchString(vm) {
		return api.Refuse(http.StatusBadRequest, "Invalid VM reference")
	}
	s, err := opened(c, "vmware")
	if err != nil {
		return err
	}
	at, vcenter, err := CopyInterfacesOf(c.Context(), s, vm)
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	data := object{"hostName": at.Host, "source": map[bool]string{true: "vcenter", false: "esxi"}[vcenter], "vnics": at.Adapters}
	some(data, "defaultDevice", at.Default)
	return c.JSON(http.StatusOK, object{"data": data})
}

// CopyInterfacesOf signs in and reads the adapters of the host a machine runs
// on. vcenter reports whether the source is a vCenter.
func CopyInterfacesOf(ctx context.Context, s Source, vm string) (at CopyInterfaces, vcenter bool, err error) {
	v, err := DialVSphere(ctx, s)
	if err != nil {
		return CopyInterfaces{}, false, err
	}
	defer v.Close(ctx)
	at, err = v.CopyInterfaces(ctx, vm)
	return at, v.VCenter, err
}

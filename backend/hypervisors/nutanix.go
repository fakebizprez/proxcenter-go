package hypervisors

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// prism is the API of Nutanix Prism Central, version 3.
type prism struct {
	remote remote
	url    string
	auth   string
}

func newPrism(s Source) prism {
	return prism{newRemote("Nutanix Prism Central", s.Insecure), strings.TrimSuffix(s.BaseURL, "/"), basic(s)}
}

func basic(s Source) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(s.User+":"+s.Password))
}

func (p prism) call(ctx context.Context, method, path string, body object) (object, error) {
	within, text := 30*time.Second, ""
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		within, text = 2*time.Minute, string(raw)
	}
	res, raw, err := p.remote.send(ctx, within, method, p.url+"/api/nutanix/v3"+path, map[string]string{"Authorization": p.auth, "Content-Type": "application/json", "Accept": "application/json"}, text)
	if err != nil {
		return nil, err
	}
	if !good(res) {
		return nil, failed("Nutanix API %s %s failed: %s %s", method, path, res.Status, head(string(raw), 2000))
	}
	var out any
	if json.Unmarshal(raw, &out) != nil {
		return nil, failed("Nutanix Prism Central sent an answer that is not valid JSON")
	}
	o, _ := out.(object)
	return o, nil
}

func nutanixStatus(c *api.Call) error {
	s, err := view(c, "nutanix")
	if err != nil {
		return err
	}
	p := newPrism(s)
	defer p.remote.close()
	found, err := p.call(c.Context(), http.MethodPost, "/clusters/list", object{"kind": "cluster", "length": 1})
	clusters := items(found["entities"])
	if err == nil && len(clusters) == 0 {
		err = failed("No clusters found - verify Prism Central credentials and permissions")
	}
	if err != nil {
		if m := err.Error(); strings.Contains(m, "401") || strings.Contains(m, "403") || strings.Contains(m, "credentials") {
			return c.JSON(http.StatusOK, object{"data": object{"status": "auth_error", "host": p.url, "warning": "Invalid credentials"}})
		}
		return answer(http.StatusBadGateway, err)
	}
	config := at(clusters[0], "status", "resources", "config")
	return c.JSON(http.StatusOK, object{"data": object{
		"connected": true, "status": "online", "host": p.url, "type": "nutanix",
		"version":     either(str(at(config, "software_map", "NOS", "version"), at(config, "build", "version")), "unknown"),
		"clusterName": either(str(at(clusters[0], "status", "name"), at(clusters[0], "spec", "name")), "unknown"),
	}})
}

// prismVM is a machine as the routes show it.
type prismVM struct {
	id, name, power            string
	cpus, memory, size         float64
	cluster, host, description string
	system                     string
}

func readPrismVM(entity any) prismVM {
	field := func(name string) any {
		return pick(at(entity, "status", "resources", name), at(entity, "spec", "resources", name))
	}
	atLeast1 := func(n float64) float64 {
		if n == 0 {
			return 1
		}
		return n
	}
	vm := prismVM{
		id: str(at(entity, "metadata", "uuid")), name: either(str(at(entity, "status", "name"), at(entity, "spec", "name")), "Unknown"),
		power: either(str(at(entity, "status", "resources", "power_state")), "OFF"),
		cpus:  atLeast1(num(field("num_sockets"))) * atLeast1(num(field("num_vcpus_per_socket"))), memory: num(field("memory_size_mib")),
		cluster: str(at(field("cluster_reference"), "name")), host: str(at(field("host_reference"), "name")),
		description: str(at(entity, "status", "description"), at(entity, "spec", "description")),
	}
	for _, d := range items(field("disk_list")) {
		if at(d, "device_properties", "device_type") != "CDROM" {
			vm.size += prismSize(d)
		}
	}
	if !truthy(at(entity, "status", "resources", "guest_customization", "cloud_init", "meta_data")) {
		vm.system = str(at(entity, "status", "resources", "guest_tools", "nutanix_guest_tools", "guest_os_version"))
	}
	return vm
}

func truthy(v any) bool { return pick(v) != nil }

func prismSize(disk any) float64 {
	return num(at(disk, "disk_size_bytes"), num(at(disk, "disk_size_mib"))*(1<<20))
}

func (vm prismVM) status() string { return status(vm.power, "ON", "-") }

const mostPages = 100 // of 500 machines

func nutanixList(c *api.Call) error {
	s, err := view(c, "nutanix")
	if err != nil {
		return err
	}
	p := newPrism(s)
	defer p.remote.close()
	vms := []object{}
	for pages, offset := 0, 0; ; pages++ {
		if pages == mostPages {
			return api.Refuse(http.StatusInternalServerError, "Nutanix Prism Central lists too many machines")
		}
		page, err := p.call(c.Context(), http.MethodPost, "/vms/list", object{"kind": "vm", "length": 500, "offset": offset})
		if err != nil {
			return answer(http.StatusInternalServerError, err)
		}
		found := items(page["entities"])
		for _, entity := range found {
			vm := readPrismVM(entity)
			o := object{"vmid": vm.id, "name": vm.name, "status": vm.status(), "power_state": vm.power}
			some(o, "cpu", vm.cpus)
			some(o, "memory_size_MiB", vm.memory)
			some(o, "guest_OS", vm.system)
			some(o, "committed", vm.size)
			some(o, "clusterName", vm.cluster)
			vms = append(vms, o)
		}
		if offset += len(found); len(found) == 0 || float64(offset) >= num(at(page, "metadata", "total_matches")) {
			break
		}
	}
	return c.JSON(http.StatusOK, object{"data": object{"vms": vms, "connectionName": s.Name}})
}

var prismID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

func nutanixMachine(c *api.Call) error {
	s, err := view(c, "nutanix")
	if err != nil {
		return err
	}
	id := c.Param("vmid")
	if !prismID.MatchString(id) {
		return api.Refuse(http.StatusBadRequest, "Invalid VM reference")
	}
	p := newPrism(s)
	defer p.remote.close()
	entity, err := p.call(c.Context(), http.MethodGet, "/vms/"+id, nil)
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	vm := readPrismVM(entity)
	disks, total := []object{}, 0.0
	for i, d := range p.disks(c.Context(), id) {
		total += d.size
		o := object{"label": fmt.Sprintf("Disk %d (%s)", i, d.bus), "capacityBytes": d.size, "fileName": d.id, "thinProvisioned": false, "deviceBus": d.bus}
		some(o, "storageContainerUuid", d.container)
		disks = append(disks, o)
	}
	data := object{
		"vmid": vm.id, "name": vm.name, "numCPU": vm.cpus, "numCoresPerSocket": 1, "sockets": vm.cpus, "memoryMB": vm.memory,
		"firmware": "bios", "annotation": vm.description, "powerState": vm.power, "status": vm.status(), "uuid": vm.id, "ipAddress": "", "hostName": vm.host,
		"committed": total, "uncommitted": 0, "provisioned": total, "disks": disks, "networks": []object{}, "snapshotCount": 0, "connectionId": s.ID, "connectionName": s.Name,
	}
	some(data, "guestOS", vm.system)
	some(data, "clusterName", vm.cluster)
	return c.JSON(http.StatusOK, object{"data": data})
}

type prismDisk struct {
	id, bus, container string
	size               float64
}

// disks returns the disks of a machine, and those of the volume groups it
// uses. What cannot be read is left out.
func (p prism) disks(ctx context.Context, id string) []prismDisk {
	entity, err := p.call(ctx, http.MethodGet, "/vms/"+id, nil)
	if err != nil {
		return nil
	}
	all := items(pick(at(entity, "status", "resources", "disk_list"), at(entity, "spec", "resources", "disk_list")))
	groups := map[string]any{}
	for _, d := range all {
		if at(d, "device_properties", "device_type") == "VOLUME_GROUP" {
			found, err := p.call(ctx, http.MethodPost, "/volume_groups/list", object{"kind": "volume_group", "length": 100})
			if err == nil {
				for _, g := range items(found["entities"]) {
					groups[str(at(g, "metadata", "uuid"))] = g
				}
			}
			break
		}
	}
	var out []prismDisk
	for _, d := range all {
		group := str(at(d, "volume_group_reference", "uuid"))
		switch kind := at(d, "device_properties", "device_type"); {
		case kind == "CDROM":
		case kind == "VOLUME_GROUP" && group != "":
			g := groups[group]
			for _, inner := range items(pick(at(g, "status", "resources", "disk_list"), at(g, "spec", "resources", "disk_list"))) {
				out = append(out, prismDisk{str(at(inner, "uuid")), "SCSI", str(at(inner, "storage_container_uuid")), prismSize(inner)})
			}
		default:
			address := at(d, "device_properties", "disk_address")
			out = append(out, prismDisk{
				id: str(at(d, "data_source_reference", "uuid"), at(d, "uuid"), at(address, "device_uuid")), bus: either(str(at(address, "adapter_type")), "SCSI"),
				container: str(at(d, "storage_config", "storage_container_reference", "uuid")), size: prismSize(d),
			})
		}
	}
	return out
}

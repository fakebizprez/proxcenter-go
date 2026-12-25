package harness

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
)

// The hypervisor scenarios use the users of cnStage. scoped holds every
// permission on the connection "esx" alone, and mia owns the connection "hers".
const hyPassword = "se:cret"

// hySource adds a connection to a hypervisor with a fixed id. The address may
// have variables.
func hySource(id, kind, sub, address string, insecure bool, more ...string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		keys, err := s.Keyring()
		if err != nil {
			t.Fatal(err)
		}
		user, tenant, share := "root", "default", ""
		for i := 0; i < len(more); i += 2 {
			switch more[i] {
			case "user":
				user = more[i+1]
			case "tenant":
				tenant = more[i+1]
			case "share":
				share = more[i+1]
			}
		}
		sealed, err := keys.Encrypt(user + ":" + hyPassword)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB.Exec(t.Context(), `INSERT INTO "Connection" (id, tenant_id, name, type, sub_type, "baseUrl", "insecureTLS", "apiTokenEnc", hyperv_share_name, "updatedAt")
			VALUES ($1, $2, 'the ' || $1, $3, nullif($4, ''), $5, $6, $7, nullif($8, ''), now())`, id, tenant, kind, sub, s.fill(address), insecure, sealed, share); err != nil {
			t.Error(err)
		}
	}
}

// hyCalls keeps what a stand-in was asked. Calls that Node sends without
// waiting have no order, so they are sorted when ordered is false.
type hyCalls struct {
	mu      sync.Mutex
	calls   []string
	ordered bool
}

func (c *hyCalls) add(call obj) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, encode(call))
}

func (c *hyCalls) take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	taken := c.calls
	c.calls = nil
	if !c.ordered {
		slices.Sort(taken)
	}
	return taken
}

var hyBetweenTags = regexp.MustCompile(`>\s+<`)

func hyTight(xml string) string {
	return hyBetweenTags.ReplaceAllString(strings.TrimSpace(xml), "><")
}

// hyVSphere is a stand-in for ESXi and vCenter. The first part of the path says
// which: /esxi, /v5 and /v6 (older hosts), /vc, /old (a vCenter before 8.0 U2)
// or /deaf, which answers nothing but errors.
type hyVSphere struct {
	hyCalls
	mu sync.Mutex
	// props has the values of the objects, by type, id and property.
	props map[string]map[string]map[string]string
}

func hyMatch(expr, text string) string {
	if m := regexp.MustCompile(expr).FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

func hyFault(message, kind string) string {
	return `<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>` + message + `</faultstring><detail><` + kind + `Fault xmlns="urn:vim25" xsi:type="` + kind + `"><localizedMessage>` + message + ` here</localizedMessage></` + kind + `Fault></detail></soapenv:Fault>`
}

func (h *hyVSphere) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	body := hyMatch(`(?s)<soapenv:Body>(.*)</soapenv:Body>`, hyTight(string(raw)))
	kind, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	h.add(obj{"method": r.Method, "path": r.URL.RequestURI(), "cookie": r.Header.Get("Cookie"), "action": r.Header.Get("SOAPAction"), "body": body})
	reply := func(status int, inner string) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `<?xml version="1.0"?><soapenv:Envelope><soapenv:Body>`+inner+`</soapenv:Body></soapenv:Envelope>`)
	}
	method := hyMatch(`^<urn:(\w+)`, body)
	if kind == "deaf" {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "no <host>")
		return
	}
	release, host := map[string]string{"esxi": "7.0.3", "v5": "5.5.0", "v6": "6.5.0"}[kind]
	vcenter := !host
	if method != "RetrieveServiceContent" && method != "Login" && r.Header.Get("Cookie") != `vmware_soap_session="1"` {
		reply(500, hyFault("The session is not authenticated.", "NotAuthenticated"))
		return
	}
	switch method {
	case "RetrieveServiceContent":
		about := `<about><fullName>VMware ESXi 7.0.3 build-1</fullName><version>` + release + `</version><apiType>HostAgent</apiType><apiVersion>7.0.3.0</apiVersion></about>`
		if vcenter {
			about = `<rootFolder type="Folder">group-d1</rootFolder><propertyCollector type="PropertyCollector">propertyCollector</propertyCollector><about><fullName>VMware vCenter Server 8.0.3 build-2</fullName><version>8.0.3</version><apiType>VirtualCenter</apiType></about><sessionManager type="SessionManager">SessionManager</sessionManager>`
		}
		reply(200, `<RetrieveServiceContentResponse xmlns="urn:vim25"><returnval>`+about+`</returnval></RetrieveServiceContentResponse>`)
	case "Login":
		if !strings.Contains(body, "<urn:password>"+hyPassword+"</urn:password>") {
			status := 500
			if strings.Contains(body, "<urn:userName>polite<") {
				status = 200
			}
			reply(status, hyFault("Cannot complete login due to an incorrect user name or password.", "InvalidLogin"))
			return
		}
		w.Header().Set("Set-Cookie", `vmware_soap_session="1"; Path=/; HttpOnly; Secure;`)
		reply(200, `<LoginResponse xmlns="urn:vim25"><returnval><key>52-1</key></returnval></LoginResponse>`)
	case "ExportVm":
		vm := hyMatch(`<urn:_this type="VirtualMachine">([^<]*)<`, body)
		h.mu.Lock()
		lease := h.props["HttpNfcLease"]["lease-"+vm]
		h.mu.Unlock()
		if lease == nil {
			reply(500, hyFault("The attempted operation cannot be performed in the current state", "InvalidPowerState"))
			return
		}
		reply(200, `<ExportVmResponse><returnval type="HttpNfcLease">lease-`+vm+`</returnval></ExportVmResponse>`)
	case "Logout", "DestroyView", "HttpNfcLeaseAbort":
		reply(200, "<"+method+"Response/>")
	case "CreateContainerView":
		reply(200, `<CreateContainerViewResponse><returnval type="ContainerView">session[1]view-1</returnval></CreateContainerViewResponse>`)
	case "RetrieveProperties":
		edition := `<LicenseManagerLicenseInfo><editionKey>esx.enterprisePlus.cpuPackage</editionKey></LicenseManagerLicenseInfo>`
		if !vcenter {
			edition = `<LicenseManagerLicenseInfo><editionKey>esxiFree</editionKey></LicenseManagerLicenseInfo>`
		}
		reply(200, `<RetrievePropertiesResponse><returnval><propSet><name>licenses</name><val>`+edition+`</val></propSet></returnval></RetrievePropertiesResponse>`)
	case "RetrievePropertiesEx", "ContinueRetrievePropertiesEx":
		h.read(kind, method, body, reply)
	default:
		reply(500, hyFault("Unknown method "+method, "InvalidRequest"))
	}
}

func (h *hyVSphere) read(kind, method, body string, reply func(int, string)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	base := hyMatch(`<urn:type>(\w+)</urn:type>`, body)
	var ids []string
	for _, m := range regexp.MustCompile(`<urn:obj type="[^"]*">([^<]*)</urn:obj>`).FindAllStringSubmatch(body, -1) {
		ids = append(ids, m[1])
	}
	token := ""
	if strings.Contains(body, "TraversalSpec") || method == "ContinueRetrievePropertiesEx" {
		base, ids = "VirtualMachine", slices.Sorted(maps.Keys(h.props["VirtualMachine"]))
		ids = slices.DeleteFunc(ids, func(id string) bool { return id == "vm-gone" })
		// The answer comes in two pages.
		if method == "ContinueRetrievePropertiesEx" {
			ids = ids[2:]
		} else {
			ids, token = ids[:2], "<token>1</token>"
		}
	}
	if kind == "old" && strings.Contains(body, "guest.guestDetailedData") {
		reply(500, hyFault("", "InvalidProperty"))
		return
	}
	var out strings.Builder
	for _, id := range ids {
		found := h.props[base][id]
		if found == nil {
			status := 500
			if id == "vm-lost" { // a host that sends a fault as a success
				status = 200
			}
			reply(status, hyFault("The object 'vim."+base+":"+id+"' has already been deleted or has not been completely created", "ManagedObjectNotFound"))
			return
		}
		concrete := base
		if c := found["type"]; c != "" {
			concrete = c
		}
		out.WriteString(`<objects><obj type="` + concrete + `">` + id + `</obj>`)
		for _, name := range slices.Sorted(maps.Keys(found)) {
			if method == "ContinueRetrievePropertiesEx" || strings.Contains(body, "<urn:pathSet>"+name+"</urn:pathSet>") {
				val := found[name]
				if !strings.HasPrefix(val, "<val") {
					val = `<val xsi:type="xsd:string">` + val + `</val>`
				}
				out.WriteString(`<propSet><name>` + name + `</name>` + val + `</propSet>`)
			}
		}
		out.WriteString(`</objects>`)
	}
	reply(200, `<`+method+`Response xmlns="urn:vim25"><returnval>`+token+out.String()+`</returnval></`+method+`Response>`)
}

const hyHardware = `<val xsi:type="ArrayOfVirtualDevice">
<VirtualDevice xsi:type="ParaVirtualSCSIController"><key>1000</key><deviceInfo><label>SCSI controller 0</label></deviceInfo></VirtualDevice>
<VirtualDevice xsi:type="VirtualDisk"><key>2000</key><deviceInfo><label>Hard disk 1</label><summary>16 GB</summary></deviceInfo><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>[ds1] it&apos;s web/web.vmdk</fileName><diskMode>persistent</diskMode><thinProvisioned>true</thinProvisioned><sharing>sharingNone</sharing><changeId>52 a/1</changeId></backing><controllerKey>1000</controllerKey><unitNumber>0</unitNumber><capacityInKB>16777216</capacityInKB><capacityInBytes>17179869184</capacityInBytes></VirtualDevice>
<VirtualDevice xsi:type="VirtualDisk"><key>2001</key><deviceInfo><label>Hard disk 2</label></deviceInfo><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>[ds2] web/data.vmdk</fileName><diskMode>independent_persistent</diskMode></backing><controllerKey>15000</controllerKey><unitNumber>1</unitNumber><capacityInKB>1024</capacityInKB></VirtualDevice>
<VirtualDevice xsi:type="VirtualE1000e"><key>4000</key><deviceInfo><label>Network adapter 1</label><summary>VM &amp; Net</summary></deviceInfo><connectable><connected>false</connected></connectable><slotInfo><pciSlotNumber>192</pciSlotNumber></slotInfo><macAddress>00:50:56:aa:bb:01</macAddress></VirtualDevice>
<VirtualDevice xsi:type="VirtualVmxnet3"><key>4001</key><deviceInfo><label>Network adapter 2</label><summary>DVSwitch: 50 1f</summary></deviceInfo><backing><port><portgroupKey>dvportgroup-7</portgroupKey></port></backing><connectable><connected>true</connected></connectable><macAddress>00:50:56:aa:bb:02</macAddress></VirtualDevice>
<VirtualDevice xsi:type="VirtualTPM"><key>11000</key></VirtualDevice></val>`

func hyRef(kind, id string) string {
	return `<val xsi:type="ManagedObjectReference" type="` + kind + `">` + id + `</val>`
}

func newHyVSphere() *hyVSphere {
	power := func(s string) string { return `<val xsi:type="VirtualMachinePowerState">` + s + `</val>` }
	usage := `<val xsi:type="ArrayOfVirtualMachineUsageOnDatastore"><VirtualMachineUsageOnDatastore><datastore type="Datastore">datastore-1</datastore><committed>1073741824</committed><uncommitted>2048</uncommitted><unshared>1</unshared></VirtualMachineUsageOnDatastore></val>`
	return &hyVSphere{props: map[string]map[string]map[string]string{
		"VirtualMachine": {
			"vm-1": {"name": "it&apos;s &lt;web&gt;", "runtime.powerState": power("poweredOn"), "config.guestId": "almalinux_64Guest", "config.guestFullName": "AlmaLinux (64-bit)", "config.hardware.numCPU": "4", "config.hardware.numCoresPerSocket": "3",
				"config.hardware.memoryMB": "2048", "config.template": "false", "storage.perDatastoreUsage": usage, "runtime.host": hyRef("HostSystem", "host-1"), "guest.toolsStatus": "toolsOk", "summary.guest.toolsRunningStatus": "guestToolsRunning",
				"guest.guestId": "almalinux_64Guest", "guest.guestFullName": "AlmaLinux (64-bit)", "guest.guestDetailedData": "distroName=&apos;AlmaLinux&apos; distroVersion=&apos;10.1&apos;", "config.version": "vmx-19", "config.uuid": "4210-1", "config.firmware": "efi",
				"config.annotation": "a &amp; b", "guest.toolsRunningStatus": "guestToolsRunning", "guest.ipAddress": "10.0.0.9", "guest.hostName": "web", "runtime.bootTime": "2026-01-02T03:04:05Z", "runtime.maxCpuUsage": "9000",
				"config.hardware.device": hyHardware, "snapshot": `<val xsi:type="VirtualMachineSnapshotInfo"><currentSnapshot type="VirtualMachineSnapshot">snapshot-2</currentSnapshot><rootSnapshotList><snapshot type="VirtualMachineSnapshot">snapshot-1</snapshot><name>one</name><childSnapshotList><snapshot type="VirtualMachineSnapshot">snapshot-2</snapshot><name>two</name></childSnapshotList></rootSnapshotList></val>`},
			"vm-2": {"name": "db", "runtime.powerState": power("suspended"), "config.guestId": "rhel9_64Guest", "config.guestFullName": "Red Hat Enterprise Linux 9 (64-bit)", "config.hardware.numCPU": "2", "config.hardware.memoryMB": "512", "runtime.host": hyRef("HostSystem", "host-2"),
				"config.extraConfig":     `<val xsi:type="ArrayOfOptionValue"><OptionValue><key>guestInfo.detailed.data</key><value xsi:type="xsd:string">distroName=&apos;Red Hat Enterprise Linux&apos; distroVersion=&apos;10.0&apos;</value></OptionValue></val>`,
				"config.hardware.device": `<val xsi:type="ArrayOfVirtualDevice"><VirtualDevice xsi:type="VirtualPCNet32"><deviceInfo><label>Network adapter 1</label><summary>VM &amp; Net</summary></deviceInfo></VirtualDevice><VirtualDevice xsi:type="VirtualVmxnet3"><deviceInfo><summary>VM &amp; Net</summary></deviceInfo></VirtualDevice></val>`},
			"vm-3": {"runtime.powerState": power("poweredOff"), "config.template": "true", "runtime.host": hyRef("HostSystem", "host-3"), "guest.guestFullName": "Rocky Linux 10 (64-bit)"},
			"vm-4": {"name": "win", "runtime.powerState": power("poweredOff"), "config.guestId": "windows2019srv_64Guest", "config.guestFullName": "Microsoft Windows Server 2019", "runtime.host": hyRef("HostSystem", "ha-host")},
		},
		"DistributedVirtualPortgroup": {"dvportgroup-7": {"name": "Prod &amp; co"}},
		"HostSystem": {
			"host-1": {"name": "esx1.lab", "parent": hyRef("ClusterComputeResource", "domain-c1"), "runtime.connectionState": "connected", "runtime.powerState": "poweredOn", "configManager.virtualNicManager": hyRef("HostVirtualNicManager", "nicManager-1"),
				"config.network.vnic":                    `<val xsi:type="ArrayOfHostVirtualNic"><HostVirtualNic><device>vmk0</device><key>key-vim.host.VirtualNic-vmk0</key><portgroup>Management Network</portgroup><spec><ip><dhcp>false</dhcp><ipAddress>10.0.0.1</ipAddress><subnetMask>255.255.255.0</subnetMask></ip><mac>00:50:56:00:00:01</mac><mtu>1500</mtu></spec></HostVirtualNic><HostVirtualNic><device>vmk1</device><key>key-vim.host.VirtualNic-vmk1</key><portgroup></portgroup><spec><ip><ipAddress>10.1.0.1</ipAddress><subnetMask>255.255.0.0</subnetMask></ip><distributedVirtualPort><portKey>1</portKey></distributedVirtualPort><mtu>9000</mtu></spec></HostVirtualNic><HostVirtualNic><device>vmk2</device><spec><ip></ip></spec></HostVirtualNic></val>`,
				"config.virtualNicManagerInfo.netConfig": `<val xsi:type="ArrayOfVirtualNicManagerNetConfig"><VirtualNicManagerNetConfig><nicType>vmotion</nicType><selectedVnic>vmotion.key-vim.host.VirtualNic-vmk1</selectedVnic></VirtualNicManagerNetConfig><VirtualNicManagerNetConfig><nicType>vSphereBackupNFC</nicType><candidateVnic><device>vmk0</device></candidateVnic><selectedVnic>vSphereBackupNFC.key-vim.host.VirtualNic-vmk1</selectedVnic></VirtualNicManagerNetConfig><VirtualNicManagerNetConfig><nicType>management</nicType><selectedVnic>key-vim.host.VirtualNic-vmk0</selectedVnic></VirtualNicManagerNetConfig></val>`},
			"host-2":  {"name": "esx2.lab", "parent": hyRef("ComputeResource", "domain-s2"), "runtime.connectionState": "notResponding", "runtime.powerState": "standBy", "config.network.vnic": `<val/>`},
			"host-3":  {"name": "esx3.lab", "parent": hyRef("ComputeResource", "domain-s3"), "runtime.connectionState": "disconnected"},
			"ha-host": {"name": "localhost.localdomain", "config.network.vnic": `<val xsi:type="ArrayOfHostVirtualNic"><HostVirtualNic><device>vmk0</device><spec><ip><ipAddress>10.0.0.1</ipAddress></ip></spec></HostVirtualNic></val>`},
		},
		"ComputeResource": {
			"domain-c1": {"type": "ClusterComputeResource", "name": "Cluster A", "parent": hyRef("Folder", "group-h1")},
			"domain-s2": {"name": "esx2.lab", "parent": hyRef("Folder", "group-h1")},
			"domain-s3": {"name": "esx3.lab", "parent": hyRef("Folder", "group-nested")},
		},
		"Folder":     {"group-h1": {"parent": hyRef("Datacenter", "datacenter-1")}, "group-nested": {"parent": hyRef("Folder", "group-h1")}},
		"Datacenter": {"datacenter-1": {"name": "DC &amp; one"}},
	}}
}

// hyAddVSphere puts it at {{vsphere}}.
func hyAddVSphere(h *hyVSphere) func(testing.TB, *Side) { return hyAddVSphereAt(h, h.take) }

func hyAddVSphereAt(h http.Handler, take func() []string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		server := httptest.NewTLSServer(h)
		t.Cleanup(server.Close)
		s.AddStandIn("vsphere", server.URL, take)
		s.mask.hide(strings.TrimPrefix(server.URL, "https://"), "<vsphere host>")
	}
}

// hyPrism is a stand-in for Nutanix Prism Central, at {{prism}}. The first part
// of the path chooses an odd answer.
func hyPrism(t testing.TB, s *Side) {
	calls := &hyCalls{ordered: true}
	disk := func(kind, more string) string {
		return `{"device_properties": {"device_type": "` + kind + `", "disk_address": {"device_index": 0, "adapter_type": "SATA", "device_uuid": "dev-1"}}` + more + `}`
	}
	one := `{"metadata": {"uuid": "nx-1"}, "spec": {"name": "spec name", "description": "from the spec"}, "status": {"name": "web", "resources": {"num_sockets": 2, "num_vcpus_per_socket": 4, "memory_size_mib": 4096, "power_state": "ON",
		"cluster_reference": {"name": "c1"}, "host_reference": {"name": "h1"}, "guest_tools": {"nutanix_guest_tools": {"guest_os_version": "linux:64:Rocky"}}, "nic_list": [{"mac_address": "50:6b:8d:00:00:01"}],
		"disk_list": [` + disk("DISK", `, "uuid": "d1", "data_source_reference": {"uuid": "vmdisk-1"}, "disk_size_bytes": 1000, "storage_config": {"storage_container_reference": {"uuid": "sc1"}}`) + `, ` + disk("CDROM", `, "disk_size_mib": 9`) + `, ` + disk("DISK", `, "disk_size_mib": 2`) + `,
		{"device_properties": {"device_type": "VOLUME_GROUP"}, "volume_group_reference": {"uuid": "vg1"}}]}}}`
	two := `{"metadata": {"uuid": "nx-2"}, "spec": {"name": "db", "resources": {"num_sockets": 3, "memory_size_mib": 10}}, "status": {"resources": {"guest_customization": {"cloud_init": {"meta_data": "x"}}, "guest_tools": {"nutanix_guest_tools": {"guest_os_version": "hidden"}}}}}`
	var (
		mu     sync.Mutex
		images int
		looks  = map[string]int{}
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body, err := decode(raw)
		if err != nil {
			body = string(raw)
		}
		calls.add(obj{"method": r.Method, "path": r.URL.RequestURI(), "authorization": r.Header.Get("Authorization"), "type": r.Header.Get("Content-Type"), "body": body})
		odd, path, _ := strings.Cut(r.URL.Path, "/api/nutanix/v3")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case odd == "/denied":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"state": "ERROR"}`)
		case odd == "/broken":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `oops`)
		case odd == "/empty":
			_, _ = io.WriteString(w, `{"entities": []}`)
		case path == "/clusters/list":
			_, _ = io.WriteString(w, `{"entities": [{"status": {"name": "prism", "resources": {"config": {"build": {"version": "6.5"}}}}}]}`)
		case path == "/vms/list" && strings.Contains(string(raw), `"offset":0`):
			_, _ = io.WriteString(w, `{"metadata": {"total_matches": 2}, "entities": [`+one+`]}`)
		case path == "/vms/list":
			_, _ = io.WriteString(w, `{"metadata": {"total_matches": 2}, "entities": [`+two+`]}`)
		case path == "/vms/nx-1":
			_, _ = io.WriteString(w, one)
		case path == "/vms/nx-2":
			_, _ = io.WriteString(w, two)
		case path == "/vms/nx-3":
			_, _ = io.WriteString(w, strings.ReplaceAll(one, "vmdisk-1", "vmdisk-broken"))
		case path == "/images" && r.Method == http.MethodPost:
			mu.Lock()
			images++
			id := fmt.Sprint(images)
			mu.Unlock()
			if strings.Contains(string(raw), "vmdisk-broken") {
				id = "broken-" + id
			}
			_, _ = io.WriteString(w, `{"metadata": {"uuid": "img-`+id+`"}, "status": {"execution_context": {"task_uuid": "task-`+id+`"}}}`)
		case strings.HasPrefix(path, "/tasks/"):
			mu.Lock()
			looks[path]++
			n := looks[path]
			mu.Unlock()
			state := "SUCCEEDED"
			if n < 2 {
				state = "RUNNING"
			} else if strings.Contains(path, "broken") {
				state = `FAILED", "error_detail": "the disk is in use`
			}
			_, _ = io.WriteString(w, `{"status": "`+state+`"}`)
		case strings.HasPrefix(path, "/images/") && r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, `{}`)
		case path == "/volume_groups/list":
			_, _ = io.WriteString(w, `{"entities": [{"metadata": {"uuid": "vg1"}, "status": {"resources": {"disk_list": [{"uuid": "vgd", "index": 4, "disk_size_mib": 5, "storage_container_uuid": "sc2"}]}}}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code": 404}`)
		}
	}))
	t.Cleanup(server.Close)
	s.AddStandIn("prism", server.URL, calls.take)
}

// hyXen is a stand-in for an XCP-ng pool and for Xen Orchestra, at {{pool}}.
func hyXen(t testing.TB, s *Side) {
	calls := &hyCalls{ordered: false} // Node asks two things at once
	records := map[string]obj{
		"VM": {
			"OpaqueRef:2": obj{"uuid": "u-2", "name_label": "zoo", "power_state": "Suspended", "VCPUs_at_startup": "2", "VCPUs_max": "4", "memory_static_max": "2147483648", "guest_metrics": "OpaqueRef:g2", "VIFs": list{"OpaqueRef:vif1"}, "VBDs": list{"OpaqueRef:vbd1", "OpaqueRef:vbd2"},
				"snapshots": list{"OpaqueRef:s1"}, "name_description": "animals", "HVM_boot_params": obj{"firmware": "uefi"}, "tags": list{"a"}, "platform": obj{"viridian": "true"}, "other_config": obj{}},
			"OpaqueRef:1": obj{"uuid": "u-1", "name_label": "Ant", "power_state": "Running", "VCPUs_at_startup": "x", "memory_static_max": "0", "guest_metrics": "OpaqueRef:NULL", "other_config": obj{"base_template_name": "Windows Server 2019"}},
			"OpaqueRef:0": obj{"uuid": "u-0", "name_label": "dom0", "is_control_domain": true}, "OpaqueRef:t": obj{"uuid": "u-t", "name_label": "tpl", "is_a_template": true}, "OpaqueRef:s": obj{"uuid": "u-s", "name_label": "snap", "is_a_snapshot": true},
		},
		"VBD":              {"OpaqueRef:vbd1": obj{"type": "Disk", "VDI": "OpaqueRef:vdi1", "userdevice": "0"}, "OpaqueRef:vbd2": obj{"type": "CD", "empty": true, "VDI": "OpaqueRef:NULL", "userdevice": "3"}},
		"VDI":              {"OpaqueRef:vdi1": obj{"uuid": "vdi-1", "virtual_size": "10737418240", "SR": "OpaqueRef:sr1"}},
		"SR":               {"OpaqueRef:sr1": obj{"uuid": "sr-1", "type": "ext"}},
		"VM_guest_metrics": {"OpaqueRef:g2": obj{"os_version": obj{"name": "Debian 12", "distro": "debian"}, "networks": obj{"0/ipv4/0": "10.0.0.7"}}},
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var call struct {
			ID     int
			Method string
			Params list
		}
		_ = json.Unmarshal(raw, &call)
		calls.add(obj{"method": r.Method, "path": r.URL.RequestURI(), "authorization": r.Header.Get("Authorization"), "call": call.Method, "params": call.Params})
		w.Header().Set("Content-Type", "application/json")
		if odd, path, ok := strings.Cut(r.URL.Path, "/rest/v0"); ok {
			_, password, _ := r.BasicAuth()
			switch {
			case password != hyPassword:
				w.WriteHeader(http.StatusUnauthorized)
			case odd == "/tea":
				w.WriteHeader(http.StatusTeapot)
			case path == "/hosts":
				_, _ = io.WriteString(w, `[{"name_label": "x1"}, {"name_label": "x2"}]`)
			case path == "/vms" && strings.Contains(r.URL.RawQuery, "filter"):
				w.WriteHeader(http.StatusBadRequest)
			case path == "/vms":
				_, _ = io.WriteString(w, `[{"uuid": "o-1", "name_label": "", "CPUs": {"max": 3}, "memory": {"dynamic": [1, 1073741824]}, "os_version": {"distro": "debian"}}, {"uuid": "o-2"}, {"name_label": "no id"}, null, {"uuid": "o-3", "name_label": "b", "power_state": "Paused", "CPUs": {"number": 2, "max": 8}, "memory": {"size": 1572864}}]`)
			case path == "/vms/o-1":
				_, _ = io.WriteString(w, `{"uuid": "o-1", "name_label": "web", "power_state": "Running", "CPUs": {"max": 3}, "memory": {"dynamic": [1, 1073741824]}, "boot": {"firmware": "uefi"}, "addresses": {"0/ipv4/0": "10.0.0.8"}, "VIFs": ["vif-1"], "VBDs": ["vbd-1", 5], "reference_label": "windows-server_2025", "viridian": true}`)
			case path == "/vms/o-9":
				w.WriteHeader(http.StatusInternalServerError)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		fault := func(code string, data ...string) {
			_, _ = io.WriteString(w, encode(obj{"jsonrpc": "2.0", "id": call.ID, "error": obj{"code": 1, "message": code, "data": data}}))
		}
		result := func(v any) {
			_, _ = io.WriteString(w, encode(obj{"jsonrpc": "2.0", "id": call.ID, "result": v}))
		}
		arg := func(i int) string {
			if i < len(call.Params) {
				return fmt.Sprint(call.Params[i])
			}
			return ""
		}
		class, method, _ := strings.Cut(call.Method, ".")
		switch {
		case call.Method == "session.login_with_password" && r.URL.Path == "/member/jsonrpc":
			fault("HOST_IS_SLAVE", s.variables["pool"])
		case call.Method == "session.login_with_password" && r.URL.Path == "/gateway/jsonrpc":
			w.WriteHeader(http.StatusBadGateway)
		case call.Method == "session.login_with_password" && arg(1) != hyPassword:
			w.WriteHeader(http.StatusInternalServerError)
			fault("SESSION_AUTHENTICATION_FAILED", "root", "Authentication failure")
		case call.Method == "session.login_with_password":
			result("OpaqueRef:session")
		case call.Method == "session.logout":
			result("")
		case r.URL.Path == "/denied/jsonrpc":
			fault("RBAC_PERMISSION_DENIED", call.Method)
		case call.Method == "host.get_all_records":
			result(obj{"OpaqueRef:h1": obj{"uuid": "h1", "software_version": obj{"product_brand": "XenServer", "product_version": "8.4.0"}}})
		case method == "get_all_records":
			result(records[class])
		case method == "get_by_uuid":
			for ref, vm := range records["VM"] {
				if vm.(obj)["uuid"] == arg(1) {
					result(ref)
					return
				}
			}
			fault("UUID_INVALID", "VM", arg(1))
		case method == "get_record" && records[class][arg(1)] != nil:
			result(records[class][arg(1)])
		default:
			fault("HANDLE_INVALID", class, arg(1))
		}
	}))
	t.Cleanup(server.Close)
	s.AddStandIn("pool", server.URL, calls.take)
}

// hyWindows is a stand-in for WinRM on a Hyper-V host. ProxCenter always uses
// the ports 5985 and 5986, so one scenario at a time has them. The user of the
// connection chooses an odd answer.
func hyWindows(t testing.TB, s *Side) {
	calls := &hyCalls{ordered: true}
	var (
		mu     sync.Mutex
		script string
		polls  int
	)
	envelope := func(inner string) string {
		return `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>` + inner + `</s:Body></s:Envelope>`
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		text := string(raw)
		user, password, _ := r.BasicAuth()
		action := hyMatch(`<wsa:Action[^>]*>[^<]*/(\w+)</wsa:Action>`, text)
		mu.Lock()
		defer mu.Unlock()
		call := obj{"tls": r.TLS != nil, "path": r.URL.Path, "authorization": r.Header.Get("Authorization"), "action": action, "shell": hyMatch(`<wsman:Selector Name="ShellId">([^<]*)<`, text)}
		if encoded := hyMatch(`-EncodedCommand ([A-Za-z0-9+/=]+)`, text); encoded != "" {
			b, _ := base64.StdEncoding.DecodeString(encoded)
			units := make([]uint16, len(b)/2)
			for i := range units {
				units[i] = binary.LittleEndian.Uint16(b[2*i:])
			}
			script, polls = string(utf16.Decode(units)), 0
			call["script"] = script
		}
		calls.add(call)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		if password != hyPassword {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		stream := func(name, out string) string {
			return `<rsp:Stream Name="` + name + `" CommandId="C1">` + base64.StdEncoding.EncodeToString([]byte(out)) + `</rsp:Stream>`
		}
		done := `<rsp:CommandState CommandId="C1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState>`
		answer := ""
		switch action {
		case "Create":
			if user == "faulty" {
				_, _ = io.WriteString(w, envelope(`<s:Fault><s:Reason><s:Text xml:lang="en-US">The shell is not there. </s:Text></s:Reason></s:Fault>`))
				return
			}
			answer = `<rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell>`
		case "Command":
			answer = `<rsp:CommandResponse><rsp:CommandId>C1</rsp:CommandId></rsp:CommandResponse>`
		case "Receive":
			polls++
			switch {
			case user == "broken":
				answer = stream("stderr", `#< CLIXML`+"\r\n"+`<Objs><Obj S="progress">x</Obj><S S="Error">Get-VM : it&apos;s not_x000D__x000A_</S><S S="Error"> &lt;here&gt;_x000D__x000A_</S></Objs>`) + done
			case polls == 1: // the host has waited a minute for output
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, envelope(`<s:Fault><s:Reason><s:Text>The WS-Management service cannot complete the operation within the time specified in OperationTimeout.</s:Text></s:Reason></s:Fault>`))
				return
			default:
				out := hyOutput(script)
				cut := strings.Index(out, "é") + 1 // in the middle of a letter
				if polls == 2 && cut > 0 {
					answer = stream("stdout", out[:cut-1]) + `<rsp:CommandState CommandId="C1" State="x/CommandState/Running"/>`
				} else {
					answer = stream("stdout", out[max(cut-1, 0):]) + stream("stderr", "a warning") + `<rsp:Stream Name="stdout" End="true"></rsp:Stream>` + done
				}
			}
		}
		_, _ = io.WriteString(w, envelope(answer))
	})
	listen := func(port string) net.Listener {
		for end := time.Now().Add(5 * time.Minute); ; time.Sleep(200 * time.Millisecond) {
			l, err := net.Listen("tcp", "127.0.0.1:"+port)
			if err == nil {
				return l
			}
			if time.Now().After(end) {
				t.Fatal(err)
			}
		}
	}
	plain, secure := httptest.NewUnstartedServer(handler), httptest.NewUnstartedServer(handler)
	_ = plain.Listener.Close()
	_ = secure.Listener.Close()
	plain.Listener = listen("5985")
	plain.Start()
	t.Cleanup(plain.Close)
	secure.Listener = listen("5986")
	secure.StartTLS()
	t.Cleanup(secure.Close)
	s.AddStandIn("windows", "http://127.0.0.1:5985", calls.take)
	// Whoever waited here for more than a minute would see the server renew the
	// time a session was last seen, which it does once a minute.
	if _, err := s.DB.Exec(t.Context(), `UPDATE sessions SET last_seen_at = now() AT TIME ZONE 'UTC'`); err != nil {
		t.Fatal(err)
	}
}

// hyOutput is what a script prints on the stand-in.
func hyOutput(script string) string {
	const web = `{"VMId":"11111111-2222-3333-4444-555555555555","Name":"café","State":2,"ProcessorCount":4,"MemoryMB":2048,"MemoryStartupMB":1024,"DynamicMemoryMaxMB":1048576,"Generation":2,"Disks":[{"Path":"D:\\HYPERV\\web\\Virtual Hard Disks\\web.vhdx","SizeBytes":4096},{"Path":"E:\\other\\data.vhdx","SizeBytes":10}]`
	switch {
	case strings.Contains(script, "CheckpointCount"):
		switch {
		case strings.Contains(script, "aaaaaaaa"):
			return `{"State":2,"CheckpointCount":0}`
		case strings.Contains(script, "bbbbbbbb"):
			return `{"State":3,"CheckpointCount":2}`
		case strings.Contains(script, "99999999"):
			return ""
		}
		return `{"State":3,"CheckpointCount":0}`
	case strings.Contains(script, "COMPUTERNAME"):
		return `{"Hostname":"HV1","Version":"Windows Server 2022"}`
	case strings.Contains(script, "foreach ($vm in Get-VM)"):
		return `{"SharePath":"d:/hyperv/","VMs":[` + web + `},{"VMId":"b","Name":null,"State":3,"ProcessorCount":1,"MemoryMB":0,"MemoryStartupMB":512,"DynamicMemoryMaxMB":9,"Generation":1,"Disks":{"Path":"D:\\HYPERV\\db.vhd","SizeBytes":null}},{"VMId":"c","Name":"odd","State":"Paused","Disks":[]},{"VMId":"d","Name":"new","State":77}]}`
	case strings.Contains(script, "99999999"):
		return ""
	}
	return `{"SharePath":null,` + strings.TrimPrefix(web, "{") + `,"Nics":[{"MacAddress":"00155D000001"}]}`
}

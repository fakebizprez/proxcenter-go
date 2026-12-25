package servertest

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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
)

// SourcePassword is what the other platforms take for any user.
const SourcePassword = "se:cret"

// found returns the first group of a pattern in a text, or "".
func found(pattern, text string) string {
	if m := regexp.MustCompile(pattern).FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

// VSphere stands in for an ESXi host at ESXi, and for a vCenter at VCenter. It
// has four machines: web, which can come over in any way, old-app with a
// snapshot and an odd disk, win, a Windows with a TPM that is off, and desk,
// which is suspended.
type VSphere struct {
	ESXi, VCenter string
	// objects has the values of the objects, by type, id and property.
	objects map[string]map[string]map[string]string
}

func tagged(kind, value string) string {
	return `<val xsi:type="` + kind + `">` + value + `</val>`
}

func pointer(kind, id string) string {
	return `<val xsi:type="ManagedObjectReference" type="` + kind + `">` + id + `</val>`
}

func vmDisk(n int, file, mode string, gb int, thin bool) string {
	return fmt.Sprintf(`<VirtualDevice xsi:type="VirtualDisk"><key>%d</key><deviceInfo><label>Hard disk %d</label></deviceInfo><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>%s</fileName><diskMode>%s</diskMode><thinProvisioned>%t</thinProvisioned><sharing>sharingNone</sharing></backing><controllerKey>1000</controllerKey><unitNumber>%d</unitNumber><capacityInBytes>%d</capacityInBytes></VirtualDevice>`,
		2000+n, n+1, file, mode, thin, n, gb<<30)
}

func vmCard(n int, network string) string {
	return fmt.Sprintf(`<VirtualDevice xsi:type="VirtualVmxnet3"><key>%d</key><deviceInfo><label>Network adapter %d</label><summary>%s</summary></deviceInfo><connectable><connected>true</connected></connectable><macAddress>00:50:56:aa:bb:%02d</macAddress></VirtualDevice>`, 4000+n, n+1, network, n+1)
}

func vmDevices(all ...string) string {
	return tagged("ArrayOfVirtualDevice", `<VirtualDevice xsi:type="ParaVirtualSCSIController"><key>1000</key></VirtualDevice>`+strings.Join(all, ""))
}

// NewVSphere starts a stand-in.
func NewVSphere(t testing.TB) *VSphere {
	t.Helper()
	used := func(gb int) string {
		return tagged("ArrayOfVirtualMachineUsageOnDatastore", fmt.Sprintf(`<VirtualMachineUsageOnDatastore><datastore type="Datastore">datastore-1</datastore><committed>%d</committed><uncommitted>0</uncommitted></VirtualMachineUsageOnDatastore>`, gb<<30))
	}
	machine := func(name, power, id, system string, cpus, memory, gb int, more map[string]string) map[string]string {
		out := map[string]string{
			"name": name, "runtime.powerState": tagged("VirtualMachinePowerState", power), "config.guestId": id, "config.guestFullName": system, "config.hardware.numCPU": fmt.Sprint(cpus), "config.hardware.numCoresPerSocket": "2",
			"config.hardware.memoryMB": fmt.Sprint(memory), "config.template": "false", "config.version": "vmx-19", "config.firmware": "bios", "storage.perDatastoreUsage": used(gb), "runtime.host": pointer("HostSystem", "host-1"),
		}
		maps.Copy(out, more)
		return out
	}
	tools := map[string]string{"guest.toolsStatus": "toolsOk", "summary.guest.toolsRunningStatus": "guestToolsRunning", "guest.toolsRunningStatus": "guestToolsRunning"}
	web := machine("web", "poweredOn", "almalinux_64Guest", "AlmaLinux (64-bit)", 4, 8192, 22, map[string]string{
		"guest.guestDetailedData": "distroName=&apos;AlmaLinux&apos; distroVersion=&apos;10.1&apos;", "guest.ipAddress": "10.0.0.9", "guest.hostName": "web", "config.annotation": "The shop &amp; its files", "config.firmware": "efi",
		"config.hardware.device": vmDevices(vmDisk(0, "[ds1] web/web.vmdk", "persistent", 40, true), vmDisk(1, "[ds1] web/data.vmdk", "persistent", 200, true), vmCard(0, "VM Network"), vmCard(1, "Storage &amp; Backup")),
	})
	maps.Copy(web, tools)
	v := &VSphere{objects: map[string]map[string]map[string]string{
		"VirtualMachine": {
			"vm-1": web,
			"vm-2": machine("old-app", "poweredOn", "centos6_64Guest", "CentOS 6 (64-bit)", 1, 2048, 12, map[string]string{"guest.toolsStatus": "toolsNotInstalled", "guest.toolsRunningStatus": "guestToolsNotRunning", "summary.guest.toolsRunningStatus": "guestToolsNotRunning",
				"config.hardware.device": vmDevices(vmDisk(0, "[ds1] old/old.vmdk", "persistent", 20, false), vmDisk(1, "[ds1] old/log.vmdk", "independent_persistent", 5, false), vmCard(0, "VM Network")),
				"snapshot":               tagged("VirtualMachineSnapshotInfo", `<rootSnapshotList><snapshot type="VirtualMachineSnapshot">snapshot-1</snapshot><name>before</name></rootSnapshotList>`)}),
			"vm-3": machine("win", "poweredOff", "windows2022srvNext_64Guest", "Microsoft Windows Server 2022 (64-bit)", 2, 4096, 60, map[string]string{"guest.toolsStatus": "toolsOk", "config.firmware": "efi",
				"config.hardware.device": vmDevices(vmDisk(0, "[ds1] win/win.vmdk", "persistent", 80, true), vmCard(0, "VM Network"), `<VirtualDevice xsi:type="VirtualTPM"><key>11000</key></VirtualDevice>`)}),
			"vm-4": machine("desk", "suspended", "debian12_64Guest", "Debian GNU/Linux 12 (64-bit)", 2, 1024, 8, map[string]string{"config.hardware.device": vmDevices(vmDisk(0, "[ds1] desk/desk.vmdk", "persistent", 10, true), vmCard(0, "VM Network"))}),
		},
		"HostSystem": {"host-1": {"name": "esx1.lab", "parent": pointer("ClusterComputeResource", "domain-c1"), "runtime.connectionState": "connected", "runtime.powerState": "poweredOn",
			"config.network.vnic":                    tagged("ArrayOfHostVirtualNic", `<HostVirtualNic><device>vmk0</device><key>key-vim.host.VirtualNic-vmk0</key><portgroup>Management Network</portgroup><spec><ip><ipAddress>10.0.0.1</ipAddress><subnetMask>255.255.255.0</subnetMask></ip><mtu>1500</mtu></spec></HostVirtualNic><HostVirtualNic><device>vmk1</device><key>key-vim.host.VirtualNic-vmk1</key><portgroup>Storage</portgroup><spec><ip><ipAddress>10.1.0.1</ipAddress><subnetMask>255.255.0.0</subnetMask></ip><mtu>9000</mtu></spec></HostVirtualNic>`),
			"config.virtualNicManagerInfo.netConfig": tagged("ArrayOfVirtualNicManagerNetConfig", `<VirtualNicManagerNetConfig><nicType>management</nicType><selectedVnic>key-vim.host.VirtualNic-vmk0</selectedVnic></VirtualNicManagerNetConfig>`)}},
		"ComputeResource": {"domain-c1": {"type": "ClusterComputeResource", "name": "Cluster A", "parent": pointer("Folder", "group-h1")}},
		"Folder":          {"group-h1": {"parent": pointer("Datacenter", "datacenter-1")}},
		"Datacenter":      {"datacenter-1": {"name": "Vienna"}},
	}}
	s := httptest.NewTLSServer(v)
	t.Cleanup(s.Close)
	v.ESXi, v.VCenter = s.URL+"/esxi", s.URL+"/vcenter"
	return v
}

func (v *VSphere) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	body := found(`(?s)<soapenv:Body>\s*(.*?)\s*</soapenv:Body>`, string(raw))
	reply := func(status int, inner string) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `<?xml version="1.0"?><soapenv:Envelope><soapenv:Body>`+inner+`</soapenv:Body></soapenv:Envelope>`)
	}
	refuse := func(message, kind string) {
		reply(500, `<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>`+message+`</faultstring><detail><`+kind+`Fault xmlns="urn:vim25" xsi:type="`+kind+`"/></detail></soapenv:Fault>`)
	}
	switch method := found(`^<urn:(\w+)`, body); method {
	case "RetrieveServiceContent":
		about := `<about><fullName>VMware ESXi 8.0.3 build-1</fullName><version>8.0.3</version><apiType>HostAgent</apiType><apiVersion>8.0.3.0</apiVersion></about>`
		if strings.HasPrefix(r.URL.Path, "/vcenter") {
			about = `<rootFolder type="Folder">group-d1</rootFolder><propertyCollector type="PropertyCollector">propertyCollector</propertyCollector><about><fullName>VMware vCenter Server 8.0.3 build-2</fullName><version>8.0.3</version><apiType>VirtualCenter</apiType><apiVersion>8.0.3.0</apiVersion></about><sessionManager type="SessionManager">SessionManager</sessionManager>`
		}
		reply(200, `<RetrieveServiceContentResponse xmlns="urn:vim25"><returnval>`+about+`</returnval></RetrieveServiceContentResponse>`)
	case "Login":
		if !strings.Contains(body, "<urn:password>"+SourcePassword+"</urn:password>") {
			refuse("Cannot complete login due to an incorrect user name or password.", "InvalidLogin")
			return
		}
		w.Header().Set("Set-Cookie", `vmware_soap_session="1"; Path=/; HttpOnly; Secure;`)
		reply(200, `<LoginResponse xmlns="urn:vim25"><returnval><key>52-1</key></returnval></LoginResponse>`)
	case "Logout", "DestroyView":
		reply(200, "<"+method+"Response/>")
	case "CreateContainerView":
		reply(200, `<CreateContainerViewResponse><returnval type="ContainerView">view-1</returnval></CreateContainerViewResponse>`)
	case "RetrieveProperties":
		reply(200, `<RetrievePropertiesResponse><returnval><propSet><name>licenses</name><val><LicenseManagerLicenseInfo><editionKey>esx.enterprisePlus.cpuPackage</editionKey></LicenseManagerLicenseInfo></val></propSet></returnval></RetrievePropertiesResponse>`)
	case "RetrievePropertiesEx":
		kind := found(`<urn:type>(\w+)</urn:type>`, body)
		var ids []string
		for _, m := range regexp.MustCompile(`<urn:obj type="[^"]*">([^<]*)</urn:obj>`).FindAllStringSubmatch(body, -1) {
			ids = append(ids, m[1])
		}
		if strings.Contains(body, "TraversalSpec") {
			kind, ids = "VirtualMachine", slices.Sorted(maps.Keys(v.objects["VirtualMachine"]))
		}
		var out strings.Builder
		for _, id := range ids {
			has := v.objects[kind][id]
			if has == nil {
				refuse("The object 'vim."+kind+":"+id+"' has already been deleted or has not been completely created", "ManagedObjectNotFound")
				return
			}
			of := kind
			if has["type"] != "" {
				of = has["type"]
			}
			out.WriteString(`<objects><obj type="` + of + `">` + id + `</obj>`)
			for _, name := range slices.Sorted(maps.Keys(has)) {
				if !strings.Contains(body, "<urn:pathSet>"+name+"</urn:pathSet>") {
					continue
				}
				value := has[name]
				if !strings.HasPrefix(value, "<val") {
					value = tagged("xsd:string", value)
				}
				out.WriteString(`<propSet><name>` + name + `</name>` + value + `</propSet>`)
			}
			out.WriteString(`</objects>`)
		}
		reply(200, `<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval>`+out.String()+`</returnval></RetrievePropertiesExResponse>`)
	default:
		refuse("The stand-in does not know "+method, "InvalidRequest")
	}
}

// NewPrism starts a stand-in for Nutanix Prism Central with one machine, erp,
// and returns its address.
func NewPrism(t testing.TB) string {
	t.Helper()
	const erp = `{"metadata": {"uuid": "nx-1"}, "spec": {"name": "erp", "description": "books"}, "status": {"name": "erp", "resources": {"num_sockets": 2, "num_vcpus_per_socket": 2, "memory_size_mib": 16384, "power_state": "OFF",
		"cluster_reference": {"name": "blocks"}, "host_reference": {"name": "nx-host-1"}, "guest_tools": {"nutanix_guest_tools": {"guest_os_version": "linux:64:Rocky Linux 9"}},
		"disk_list": [{"device_properties": {"device_type": "DISK", "disk_address": {"device_index": 0, "adapter_type": "SCSI"}}, "uuid": "d1", "data_source_reference": {"uuid": "vmdisk-1"}, "disk_size_bytes": 107374182400}]}}}`
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, password, _ := r.BasicAuth()
		switch path := strings.TrimPrefix(r.URL.Path, "/api/nutanix/v3"); {
		case password != SourcePassword:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"state": "ERROR"}`)
		case path == "/clusters/list":
			_, _ = io.WriteString(w, `{"entities": [{"status": {"name": "blocks", "resources": {"config": {"build": {"version": "6.8"}}}}}]}`)
		case path == "/vms/list":
			_, _ = io.WriteString(w, `{"metadata": {"total_matches": 1}, "entities": [`+erp+`]}`)
		case path == "/vms/nx-1":
			_, _ = io.WriteString(w, erp)
		case path == "/volume_groups/list":
			_, _ = io.WriteString(w, `{"entities": []}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code": 404}`)
		}
	}))
	t.Cleanup(s.Close)
	return s.URL
}

// NewXen starts a stand-in for an XCP-ng pool and for Xen Orchestra, which
// answer at the same address. Both have the machine mail.
func NewXen(t testing.TB) string {
	t.Helper()
	type object = map[string]any
	records := map[string]object{
		"VM": {"OpaqueRef:1": object{"uuid": "u-1", "name_label": "mail", "power_state": "Running", "VCPUs_at_startup": "2", "VCPUs_max": "2", "memory_static_max": "4294967296", "guest_metrics": "OpaqueRef:g1", "VIFs": []any{"OpaqueRef:vif1"}, "VBDs": []any{"OpaqueRef:vbd1"},
			"snapshots": []any{}, "name_description": "letters", "HVM_boot_params": object{"firmware": "uefi"}, "platform": object{}, "other_config": object{}}},
		"VBD":              {"OpaqueRef:vbd1": object{"type": "Disk", "VDI": "OpaqueRef:vdi1", "userdevice": "0"}},
		"VDI":              {"OpaqueRef:vdi1": object{"uuid": "vdi-1", "virtual_size": "10737418240", "SR": "OpaqueRef:sr1"}},
		"SR":               {"OpaqueRef:sr1": object{"uuid": "sr-1", "type": "ext"}},
		"VM_guest_metrics": {"OpaqueRef:g1": object{"os_version": object{"name": "Debian 12", "distro": "debian"}, "networks": object{"0/ipv4/0": "10.0.0.7"}}},
		"host":             {"OpaqueRef:h1": object{"uuid": "h1", "software_version": object{"product_brand": "XCP-ng", "product_version": "8.3.0"}}},
	}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if path, ok := strings.CutPrefix(r.URL.Path, "/rest/v0"); ok {
			_, password, _ := r.BasicAuth()
			const mail = `{"uuid": "o-1", "name_label": "mail", "power_state": "Halted", "CPUs": {"number": 2, "max": 2}, "memory": {"size": 4294967296}, "os_version": {"name": "Debian 12"}, "boot": {"firmware": "uefi"}, "VIFs": ["vif-1"], "VBDs": ["vbd-1"]}`
			switch {
			case password != SourcePassword:
				w.WriteHeader(http.StatusUnauthorized)
			case path == "/hosts":
				_, _ = io.WriteString(w, `[{"name_label": "x1"}]`)
			case path == "/vms":
				_, _ = io.WriteString(w, `[`+mail+`]`)
			case path == "/vms/o-1":
				_, _ = io.WriteString(w, mail)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		var call struct {
			ID     int
			Method string
			Params []any
		}
		_ = json.NewDecoder(r.Body).Decode(&call)
		arg := func(i int) string {
			if i < len(call.Params) {
				return fmt.Sprint(call.Params[i])
			}
			return ""
		}
		answer := func(name string, v any) {
			_ = json.NewEncoder(w).Encode(object{"jsonrpc": "2.0", "id": call.ID, name: v})
		}
		refuse := func(code string, data ...string) {
			answer("error", object{"code": 1, "message": code, "data": data})
		}
		class, method, _ := strings.Cut(call.Method, ".")
		switch {
		case method == "login_with_password" && arg(1) != SourcePassword:
			refuse("SESSION_AUTHENTICATION_FAILED", "root", "Authentication failure")
		case method == "login_with_password":
			answer("result", "OpaqueRef:session")
		case method == "logout":
			answer("result", "")
		case method == "get_all_records":
			answer("result", records[class])
		case method == "get_by_uuid" && arg(1) == "u-1":
			answer("result", "OpaqueRef:1")
		case method == "get_record" && records[class][arg(1)] != nil:
			answer("result", records[class][arg(1)])
		default:
			refuse("HANDLE_INVALID", class, arg(1))
		}
	}))
	t.Cleanup(s.Close)
	return s.URL
}

// NewHyperV starts a stand-in for a Windows host with one machine, café, and
// returns its address. ProxCenter always uses one port for it, so the tests of
// other programs wait for theirs.
func NewHyperV(t testing.TB) string {
	t.Helper()
	var (
		mu      sync.Mutex
		scripts []string // of each command. The server sends several at once.
	)
	const machine = `"VMId":"11111111-2222-3333-4444-555555555555","Name":"café","State":3,"ProcessorCount":2,"MemoryMB":4096,"Generation":2,"Disks":[{"Path":"D:\\VMs\\cafe\\cafe.vhdx","SizeBytes":21474836480}]`
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if _, password, _ := r.BasicAuth(); password != SourcePassword {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if b, err := base64.StdEncoding.DecodeString(found(`-EncodedCommand ([A-Za-z0-9+/=]+)`, string(raw))); err == nil && len(b) > 0 {
			units := make([]uint16, len(b)/2)
			for i := range units {
				units[i] = binary.LittleEndian.Uint16(b[2*i:])
			}
			scripts = append(scripts, string(utf16.Decode(units)))
		}
		command, script := fmt.Sprintf("C%d", len(scripts)), ""
		if n, _ := strconv.Atoi(found(`CommandId="C([0-9]+)"`, string(raw))); n > 0 && n <= len(scripts) {
			command, script = fmt.Sprintf("C%d", n), scripts[n-1]
		}
		answer := ""
		switch found(`<wsa:Action[^>]*>[^<]*/(\w+)</wsa:Action>`, string(raw)) {
		case "Create":
			answer = `<rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell>`
		case "Command":
			answer = `<rsp:CommandResponse><rsp:CommandId>` + command + `</rsp:CommandId></rsp:CommandResponse>`
		case "Receive":
			out := `{"SharePath":"D:\\VMs",` + machine + `,"Nics":[]}`
			switch {
			case strings.Contains(script, "CheckpointCount"):
				out = `{"State":3,"CheckpointCount":0}`
			case strings.Contains(script, "COMPUTERNAME"):
				out = `{"Hostname":"HV1","Version":"Windows Server 2022"}`
			case strings.Contains(script, "foreach ($vm in Get-VM)"):
				out = `{"SharePath":"D:\\VMs","VMs":[{` + machine + `}]}`
			}
			answer = `<rsp:Stream Name="stdout" CommandId="` + command + `">` + base64.StdEncoding.EncodeToString([]byte(out)) + `</rsp:Stream><rsp:CommandState CommandId="` + command + `" State="x/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState>`
		}
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>`+answer+`</s:Body></s:Envelope>`)
	}))
	_ = s.Listener.Close()
	for end := time.Now().Add(5 * time.Minute); ; time.Sleep(200 * time.Millisecond) {
		l, err := net.Listen("tcp", "127.0.0.1:5985")
		if err == nil {
			s.Listener = l
			break
		}
		if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	s.Start()
	t.Cleanup(s.Close)
	return s.URL
}

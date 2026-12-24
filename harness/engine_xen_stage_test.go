package harness

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// enPool plays an XCP-ng pool and a Xen Orchestra, at {{pool}}, with one machine
// that can be migrated. It keeps the target of its lab.
type enPool struct {
	hyCalls
	*enLab

	mu     sync.Mutex
	vm     obj // what differs from the usual machine
	disks  int
	store  string // type of the storage of the disks
	power  string
	snaps  []string        // names, the first is OpaqueRef:a1
	gone   map[string]bool // refs that were destroyed
	cbt    map[string]bool
	broken map[string]list  // faults by method
	tasks  map[string]error // by ref, nil when done
	result map[string]string
	pool   obj
	hosts  obj
	nets   list
	used   int // times that a disk is still in use
	deaf   bool
}

func newENPool() *enPool {
	p := &enPool{hyCalls: hyCalls{ordered: true}, enLab: newENLab()}
	p.renew()
	return p
}

func (p *enPool) renew() {
	p.vm, p.disks, p.store, p.power, p.snaps, p.used, p.deaf = obj{}, 1, "ext", "Halted", nil, 0, false
	p.gone, p.cbt, p.broken, p.tasks, p.result = map[string]bool{}, map[string]bool{}, map[string]list{}, map[string]error{}, map[string]string{}
	p.pool, p.nets = obj{}, list{"nbd"}
	p.hosts = obj{"uuid": "h1", "software_version": obj{"product_brand": "XCP-ng", "product_version": "8.3.0"}}
}

// with changes the pool and the lab before a step.
func (p *enPool) with(change func(*enPool)) func(testing.TB, *Side) {
	return func(testing.TB, *Side) {
		p.enLab.with(func(*enLab) {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.renew()
			if change != nil {
				change(p)
			}
		})(nil, nil)
	}
}

// from migrates the machine of the pool.
func (p *enPool) from(name, source string, body []any, change func(*enPool)) Step {
	return enPost(name, "admin", enBody("u-web", append([]any{"sourceConnectionId", source, "sourceVmName", "web", "transferMode", nil}, body...)...), 200).tnBefore(p.with(change)).enWait(enQuiet)
}

func (p *enPool) steps() []Step {
	return enStage(p.proxmox, p.serve, hySource("xen", "xcpng", "xapi", "{{pool}}", true), hySource("xo", "xcpng", "", "{{pool}}/", true), func(_ testing.TB, s *Side) {
		s.SSH.ReplyWith(p.node)
		s.SSH.Together(enHashes)
		s.mask.timed = enTimed
	})
}

const enDisk = 67108864

// size is that of a disk. Each is half as large as the one before.
func (p *enPool) size(i int) string { return fmt.Sprint(enDisk >> i) }

// machine is what the pool says of its machine.
func (p *enPool) machine() obj {
	vm := obj{"uuid": "u-web", "name_label": "web", "power_state": p.power, "VCPUs_at_startup": "2", "VCPUs_max": "4", "memory_static_max": "1073741824", "guest_metrics": "OpaqueRef:9", "HVM_boot_policy": "BIOS order",
		"HVM_boot_params": obj{}, "platform": obj{}, "other_config": obj{}, "snapshots": list{}, "VIFs": list{"OpaqueRef:f1", "OpaqueRef:f0"}, "VTPMs": list{}}
	devices := list{"OpaqueRef:cd"}
	for i := range p.disks {
		devices = append(devices, fmt.Sprintf("OpaqueRef:0b%d", i))
	}
	vm["VBDs"] = devices
	for name, v := range p.vm {
		vm[name] = v
	}
	return vm
}

func (p *enPool) serve(t testing.TB, s *Side) {
	server := httptest.NewTLSServer(p)
	t.Cleanup(server.Close)
	s.AddStandIn("pool", server.URL, func() []string {
		calls := p.take()
		if !slices.ContainsFunc(calls, func(c string) bool { return !strings.Contains(c, "/rest/v0/") }) {
			slices.Sort(calls) // Node asks Xen Orchestra several things at once
		}
		return calls
	})
}

func (p *enPool) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var call struct {
		ID     int
		Method string
		Params list
	}
	_ = json.Unmarshal(raw, &call)
	p.add(obj{"method": r.Method, "path": r.URL.RequestURI(), "authorization": r.Header.Get("Authorization"), "call": call.Method, "params": call.Params})
	p.mu.Lock()
	defer p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if _, path, ok := strings.Cut(r.URL.Path, "/rest/v0/"); ok {
		v := p.orchestra(path)
		if v == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, encode(v))
		return
	}
	args := make([]string, 4)
	for i, v := range call.Params[:min(len(call.Params), 4)] {
		args[i] = fmt.Sprint(v)
	}
	answer := obj{"jsonrpc": "2.0", "id": call.ID}
	if v, fault := p.answer(call.Method, args); fault != nil {
		answer["error"] = obj{"code": 1, "message": fault[0], "data": fault[1:]}
	} else {
		answer["result"] = v
	}
	_, _ = io.WriteString(w, encode(answer))
}

// orchestra answers what Xen Orchestra is asked, nil when it has no such thing.
func (p *enPool) orchestra(path string) any {
	kind, id, _ := strings.Cut(path, "/")
	if p.broken[path] != nil {
		return nil
	}
	n := 0
	_, _ = fmt.Sscanf(id[strings.LastIndex(id, "-")+1:], "%d", &n)
	switch {
	case path == "vms/u-web":
		vm := obj{"uuid": "u-web", "name_label": "web", "power_state": p.power, "CPUs": obj{"number": 2, "max": 4}, "memory": obj{"size": 1073741824}, "boot": obj{"firmware": "bios"}, "os_version": obj{"name": "Debian 12", "distro": "debian"}, "VIFs": list{"vif-1", "vif-0"}, "snapshots": list{}}
		devices := list{"vbd-9"}
		for i := range p.disks {
			devices = append(devices, fmt.Sprintf("vbd-%d", p.disks-1-i))
		}
		vm["$VBDs"] = devices
		for name, v := range p.vm {
			vm[name] = v
		}
		return vm
	case path == "vbds/vbd-9":
		return obj{"is_cd_drive": true, "position": "3"}
	case kind == "vbds":
		return obj{"position": fmt.Sprint(n), "VDI": fmt.Sprintf("vdi-%d", n), "is_cd_drive": false}
	case kind == "vdis":
		return obj{"uuid": id, "name_label": fmt.Sprintf("it's disk %d", n), "size": enDisk >> n, "$SR": "sr-1"}
	case kind == "vifs":
		return obj{"device": fmt.Sprint(n), "MAC": fmt.Sprintf("3e:00:00:00:00:0%d", n), "$network": "net-1"}
	}
	return nil
}

// answer is the result of a call to the pool, or a fault: its code and what it
// is about.
func (p *enPool) answer(method string, args []string) (any, list) {
	if fault := p.broken[method]; fault != nil {
		return nil, fault
	}
	ref := args[1]
	invalid := list{"HANDLE_INVALID", strings.Split(method, ".")[0], ref}
	if p.gone[ref] {
		return nil, invalid
	}
	// The disk of a machine or of a snapshot, such as OpaqueRef:a2d1.
	var snapshot, disk int
	kind := strings.TrimPrefix(ref, "OpaqueRef:")
	if n, _ := fmt.Sscanf(kind, "a%dd%d", &snapshot, &disk); n != 2 {
		if n, _ = fmt.Sscanf(kind, "a%db%d", &snapshot, &disk); n != 2 {
			snapshot, disk = 0, 0
			_, _ = fmt.Sscanf(kind[min(len(kind), 2):], "%d", &disk)
		}
	}
	task := func(result string, done func()) (any, list) {
		id := fmt.Sprintf("OpaqueRef:7%x", len(p.result))
		p.result[id] = result
		if fault := p.broken["task "+method]; fault != nil {
			p.tasks[id] = fmt.Errorf("%s", encode(fault))
		} else if done != nil {
			done()
		}
		return id, nil
	}
	switch method {
	case "session.login_with_password":
		if ref != hyPassword {
			return nil, list{"SESSION_AUTHENTICATION_FAILED", args[0], "Authentication failure"}
		}
		return "OpaqueRef:session", nil
	case "session.logout", "session.get_this_host", "task.destroy", "task.cancel", "VBD.unplug", "VBD.destroy":
		return "", nil
	case "host.get_all_records":
		return obj{"OpaqueRef:h1": p.hosts}, nil
	case "host.get_record":
		return p.hosts, nil
	case "pool.get_all_records":
		return obj{"OpaqueRef:p1": obj{"master": "OpaqueRef:h1", "restrictions": p.pool}}, nil
	case "network.get_all_records":
		return obj{"OpaqueRef:n1": obj{"uuid": "net-1", "purpose": p.nets}}, nil
	case "network.get_record":
		return obj{"uuid": "net-1", "name_label": "LAN"}, nil
	case "PIF.get_all_records":
		return obj{"OpaqueRef:e1": obj{"management": true, "network": "OpaqueRef:n1"}}, nil
	case "SR.get_record":
		return obj{"uuid": "sr-1", "type": p.store}, nil
	case "VM_guest_metrics.get_record":
		return obj{"os_version": obj{"name": "Debian 12", "distro": "debian"}}, nil
	case "VIF.get_record":
		n := strings.TrimPrefix(kind, "f")
		return obj{"device": n, "MAC": "3e:00:00:00:00:0" + n, "network": "OpaqueRef:n1"}, nil

	case "VM.get_by_uuid":
		if ref != "u-web" {
			return nil, list{"UUID_INVALID", "VM", ref}
		}
		return "OpaqueRef:1", nil
	case "VM.get_record":
		if ref == "OpaqueRef:1" {
			return p.machine(), nil
		}
		n := 0
		if _, err := fmt.Sscanf(kind, "a%d", &n); err != nil || n < 1 || n > len(p.snaps) {
			return nil, invalid
		}
		devices := list{}
		for i := range p.disks {
			devices = append(devices, fmt.Sprintf("OpaqueRef:a%db%d", n, i))
		}
		return obj{"uuid": fmt.Sprintf("u-snap-%d", n), "name_label": p.snaps[n-1], "is_a_snapshot": true, "VBDs": devices}, nil
	case "VBD.get_record":
		if ref == "OpaqueRef:cd" {
			return obj{"type": "CD", "empty": true, "VDI": "OpaqueRef:NULL", "userdevice": "3"}, nil
		}
		vdi := fmt.Sprintf("OpaqueRef:0d%d", disk)
		if snapshot > 0 {
			vdi = fmt.Sprintf("OpaqueRef:a%dd%d", snapshot, disk)
		}
		return obj{"type": "Disk", "empty": false, "VDI": vdi, "userdevice": fmt.Sprint(disk)}, nil
	case "VDI.get_record":
		vdi := obj{"uuid": fmt.Sprintf("vdi-%d", disk), "name_label": fmt.Sprintf("it's disk %d", disk), "virtual_size": p.size(disk), "SR": "OpaqueRef:sr1"}
		if snapshot > 0 {
			vdi["uuid"], vdi["snapshot_of"] = fmt.Sprintf("snap-%d-%d", snapshot, disk), fmt.Sprintf("OpaqueRef:0d%d", disk)
		}
		return vdi, nil

	case "VDI.get_cbt_enabled":
		return p.cbt[ref], nil
	case "VDI.enable_cbt", "VDI.disable_cbt":
		p.cbt[ref] = method == "VDI.enable_cbt"
		return "", nil
	case "VDI.get_nbd_info":
		return list{obj{"address": "10.9.0.4", "port": 10809, "exportname": "/" + kind + "?session_id=OpaqueRef:session", "cert": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----", "subject": "xen1"}}, nil
	case "VDI.list_changed_blocks":
		// One block of 64 KiB after the first, one less after each snapshot.
		blocks := make([]byte, enDisk>>disk/65536/8)
		blocks[0] = 0xff << min(snapshot, 7)
		return base64.StdEncoding.EncodeToString(blocks), nil
	case "VDI.destroy":
		if p.used > 0 {
			p.used--
			return nil, list{"VDI_IN_USE", ref, "destroy"}
		}
		p.gone[ref] = true
		return "", nil
	case "VDI.get_VBDs":
		return list{"OpaqueRef:0b7"}, nil
	case "VBD.get_VM":
		return "OpaqueRef:dom0", nil
	case "VM.get_is_control_domain":
		return ref == "OpaqueRef:dom0", nil
	case "VM.destroy":
		p.gone[ref] = true
		return "", nil
	case "VM.get_snapshots":
		all := list{}
		for i := range p.snaps {
			if id := fmt.Sprintf("OpaqueRef:a%d", i+1); !p.gone[id] {
				all = append(all, id)
			}
		}
		return all, nil
	case "VM.get_name_label":
		n := 0
		_, _ = fmt.Sscanf(kind, "a%d", &n)
		if n < 1 || n > len(p.snaps) {
			return nil, invalid
		}
		return p.snaps[n-1], nil
	case "VM.get_power_state":
		return p.power, nil

	case "Async.VM.snapshot":
		return task(fmt.Sprintf("<value>OpaqueRef:a%d</value>", len(p.snaps)+1), func() { p.snaps = append(p.snaps, args[2]) })
	case "Async.VM.clean_shutdown", "Async.VM.hard_shutdown":
		return task("", func() {
			if !p.deaf || method == "Async.VM.hard_shutdown" {
				p.power = "Halted"
			}
		})
	case "task.get_record":
		if err := p.tasks[ref]; err != nil {
			why, _ := decode([]byte(err.Error()))
			return obj{"status": "failure", "error_info": why}, nil
		}
		return obj{"status": "success", "result": p.result[ref]}, nil
	}
	return nil, list{"MESSAGE_METHOD_UNKNOWN", method}
}

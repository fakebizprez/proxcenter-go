package hypervisors

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// Xen is a pool of XCP-ng or XenServer, or Xen Orchestra, as a migration uses it.
type Xen struct {
	xen
	s Source
}

// XenMachine is a machine of a pool with all that a migration takes over.
type XenMachine struct {
	Ref, Name, Power, System string // Ref is "" through Xen Orchestra
	CPUs, MemoryMB           int
	EFI, TPM                 bool
	Snapshots                int
	Disks                    []XenDisk
	NICs                     []NIC // by device; their network is an id
}

// Windows reports whether the system of a machine is a Windows.
func (m *XenMachine) Windows() bool { return strings.Contains(strings.ToLower(m.System), "windows") }

// Bytes is the size of all disks.
func (m *XenMachine) Bytes() (sum int64) {
	for _, d := range m.Disks {
		sum += d.Size
	}
	return sum
}

// XenDisk is a disk of a machine.
type XenDisk struct {
	ID, Ref, Label string
	StoreType      string // such as "ext", or "" when not known
	Position       int
	Size           int64
}

// OpenXen signs in to a pool, or returns Xen Orchestra without asking it.
func OpenXen(ctx context.Context, s Source) (*Xen, error) {
	x, err := openXen(ctx, s)
	if err != nil {
		return nil, err
	}
	return &Xen{x, s}, nil
}

// Close ends the session.
func (x *Xen) Close(ctx context.Context) { x.close(ctx) }

// Address is where the pool was reached.
func (x *Xen) Address() string { return x.address() }

// Pool is the session on the pool master, or nil through Xen Orchestra.
func (x *Xen) Pool() *XAPI { p, _ := x.xen.(*XAPI); return p }

// Secrets are what nobody may see of the way to the pool.
func (x *Xen) Secrets() []string {
	if p := x.Pool(); p != nil {
		return []string{x.s.Password, p.session}
	}
	auth := basic(x.s)
	return []string{x.s.Password, auth, strings.TrimPrefix(auth, "Basic ")}
}

// Product names what the pool runs, as its hosts say.
func (x *Xen) Product(ctx context.Context) string {
	hosts, _ := x.hosts(ctx)
	brand := ""
	if len(hosts) > 0 {
		brand = strings.TrimSpace(str(at(hosts[0]["software_version"], "product_brand")))
	}
	return cmp.Or(brand, "XCP-ng")
}

// KeepAlive keeps the session of a pool open.
func (x *Xen) KeepAlive(ctx context.Context) {
	if p := x.Pool(); p != nil {
		_ = p.Call(ctx, nil, "session.get_this_host", p.session)
	}
}

func position(v any) int {
	n, _ := strconv.Atoi(pattern(`^\s*(\d+)`).FindString(strings.TrimSpace(loose.Text(v))))
	return n
}

// Machine reads a machine. Unlike Node, it leaves no disk out: one that cannot
// be read is an error.
func (x *Xen) Machine(ctx context.Context, id string) (*XenMachine, error) {
	if !prismID.MatchString(id) {
		return nil, failed("Invalid VM reference")
	}
	vm, err := x.machine(ctx, id)
	if err != nil {
		return nil, err
	}
	m := &XenMachine{
		Name: either(str(vm["name_label"], vm["name"]), "Unknown"), Power: either(str(vm["power_state"]), "Halted"), System: xenSystem(vm),
		EFI: str(at(vm, "boot", "firmware"), at(vm, "HVM_boot_params", "firmware")) == "uefi", TPM: len(items(vm["VTPMs"])) > 0, Snapshots: len(items(vm["snapshots"])),
	}
	memory := num(at(vm, "memory", "size"), dynamicMemory(vm))
	m.CPUs = int(cmp.Or(num(at(vm, "CPUs", "number"), at(vm, "CPUs", "max")), 1))
	if p := x.Pool(); p != nil {
		m.Ref = str(vm["_ref"])
		m.CPUs, memory = int(cmp.Or(num(vm["VCPUs_at_startup"], vm["VCPUs_max"]), 1)), num(vm["memory_static_max"])
		err = p.devices(ctx, vm, m)
	} else {
		if m.Snapshots == 0 {
			m.Snapshots = len(items(vm["$snapshots"]))
		}
		err = x.xen.(*orchestra).devices(ctx, vm, m)
	}
	if err != nil {
		return nil, err
	}
	m.MemoryMB = whole(memory / (1 << 20))
	slices.SortStableFunc(m.Disks, func(a, b XenDisk) int { return a.Position - b.Position })
	slices.SortStableFunc(m.NICs, func(a, b NIC) int { return position(a.Label) - position(b.Label) })
	return m, nil
}

func (o *orchestra) devices(ctx context.Context, vm object, m *XenMachine) error {
	read := func(kind string, id any) (object, error) {
		if !prismID.MatchString(str(id)) {
			return nil, failed("Xen Orchestra gave an odd id")
		}
		v, err := o.get(ctx, "/"+kind+"/"+str(id))
		found, _ := v.(object)
		return found, err
	}
	for _, id := range items(vm["$VBDs"]) {
		vbd, err := read("vbds", id)
		if err != nil {
			return fmt.Errorf("a disk of the machine cannot be read: %w", err)
		}
		if truthy(vbd["is_cd_drive"]) || vbd["type"] == "CD" || str(vbd["VDI"]) == "" {
			continue
		}
		vdi, err := read("vdis", vbd["VDI"])
		if err != nil {
			return fmt.Errorf("a disk of the machine cannot be read: %w", err)
		}
		m.Disks = append(m.Disks, XenDisk{ID: str(vdi["uuid"]), Label: either(str(vdi["name_label"]), "disk-"+loose.Text(vbd["position"])), Position: position(vbd["position"]), Size: int64(num(vdi["size"]))})
	}
	for _, id := range items(pick(vm["VIFs"], vm["$VIFs"])) {
		if vif, err := read("vifs", id); err == nil && vif != nil {
			m.NICs = append(m.NICs, NIC{Label: either(loose.Text(vif["device"]), "0"), MAC: str(vif["MAC"]), Network: str(vif["$network"])})
		}
	}
	return nil
}

// disk reads the disk behind a device, or nil for one that has none.
func (x *XAPI) disk(ctx context.Context, device string) (vdi object, ref string, position int, err error) {
	var vbd object
	if err := x.Call(ctx, &vbd, "VBD.get_record", device); err != nil {
		return nil, "", 0, err
	}
	ref = str(vbd["VDI"])
	if vbd["type"] != "Disk" || truthy(vbd["empty"]) || ref == "" || ref == noRef {
		return nil, "", 0, nil
	}
	err = x.Call(ctx, &vdi, "VDI.get_record", ref)
	return vdi, ref, positionOf(vbd), err
}

func positionOf(vbd object) int { return position(vbd["userdevice"]) }

func (x *XAPI) devices(ctx context.Context, vm object, m *XenMachine) error {
	for _, device := range items(vm["VBDs"]) {
		vdi, ref, at, err := x.disk(ctx, str(device))
		if err != nil {
			return err
		}
		if vdi == nil {
			continue
		}
		var sr object
		_ = x.Call(ctx, &sr, "SR.get_record", vdi["SR"]) // only for its type
		m.Disks = append(m.Disks, XenDisk{ID: str(vdi["uuid"]), Ref: ref, Label: either(str(vdi["name_label"]), fmt.Sprint("disk-", at)), StoreType: str(sr["type"]), Position: at, Size: int64(num(vdi["virtual_size"]))})
	}
	for _, card := range items(vm["VIFs"]) {
		var vif, network object
		if x.Call(ctx, &vif, "VIF.get_record", card) != nil || vif == nil {
			continue
		}
		_ = x.Call(ctx, &network, "network.get_record", vif["network"])
		m.NICs = append(m.NICs, NIC{Label: either(str(vif["device"]), "0"), MAC: str(vif["MAC"]), Network: str(network["uuid"])})
	}
	return nil
}

// Download is where a disk is downloaded from as a VHD, and the headers for it.
// The address of a pool holds its session, so it is a secret too.
func (x *Xen) Download(d XenDisk) (address string, headers []string, err error) {
	accept := "Accept: application/octet-stream"
	if p := x.Pool(); p != nil {
		for _, ref := range []string{p.session, d.Ref} {
			if !pattern(`^OpaqueRef:[A-Za-z0-9-]{1,128}$`).MatchString(ref) {
				return "", nil, failed("Invalid XAPI reference")
			}
		}
		return p.URL + "/export_raw_vdi?session_id=" + p.session + "&vdi=" + d.Ref + "&format=vhd", []string{accept}, nil
	}
	if !pattern(`^[A-Za-z0-9-]{1,128}$`).MatchString(d.ID) {
		return "", nil, failed("Invalid VDI id: %q", d.ID)
	}
	return x.address() + "/rest/v0/vdis/" + d.ID + ".vhd", []string{"Authorization: " + basic(x.s), accept}, nil
}

// Insecure says that the certificate of the pool need not be checked.
func (x *Xen) Insecure() bool { return x.s.Insecure }

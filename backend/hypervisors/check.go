package hypervisors

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// What the checks before a migration ask of a source.

// APIVersionOf asks a host for its version, for which it needs no login.
func APIVersionOf(ctx context.Context, s Source) (string, error) {
	v := &VSphere{URL: strings.TrimSuffix(s.BaseURL, "/"), remote: newRemote("VMware host", s.Insecure)}
	defer v.remote.close()
	text, err := v.call(ctx, soapTimeout, serviceContent)
	if err == nil && refused(text) {
		err = failed("RetrieveServiceContent failed: %s", either(tag("faultstring", text), "Unknown error"))
	}
	return tag("version", text), err
}

var missingMachine = failed("VM not found on the VMware source")

// PowerAndHost returns the power state of a machine and the id of its host.
func (v *VSphere) PowerAndHost(ctx context.Context, vm string) (power, host string, err error) {
	text, err := v.call(ctx, soapTimeout, v.read("VirtualMachine", []string{"runtime.powerState", "runtime.host"}, vm))
	if err == nil && strings.Contains(text, "ManagedObjectNotFound") {
		err = missingMachine
	}
	if err != nil {
		return "", "", err
	}
	return strings.TrimSpace(prop(text, "runtime.powerState")), strings.TrimSpace(prop(text, "runtime.host")), nil
}

// machineConfig are the properties Node reads of a machine to migrate.
var machineConfig = []string{"name", "config.guestFullName", "config.guestId", "config.hardware.numCPU", "config.hardware.numCoresPerSocket", "config.hardware.memoryMB", "config.version", "config.uuid", "config.firmware",
	"config.files.vmPathName", "config.changeTrackingEnabled", "config.hardware.device", "runtime.powerState", "storage.perDatastoreUsage", "snapshot", "guest.toolsStatus", "guest.toolsRunningStatus", "guest.toolsVersionStatus2",
	"summary.guest.toolsStatus", "summary.guest.toolsRunningStatus"}

// Sizer tells how large the disks of a machine are.
type Sizer interface {
	DiskBytes(ctx context.Context, vm string) (float64, error)
	Close(ctx context.Context)
}

// DialSizer signs in to a source that tells the exact size of disks, and
// returns nil for any other.
func DialSizer(ctx context.Context, s Source) (Sizer, error) {
	if s.Type == "vmware" {
		v, err := DialVSphere(ctx, s)
		if err != nil {
			return nil, err
		}
		return v, nil
	}
	if s.Pool() {
		x, err := DialXAPI(ctx, s)
		if err != nil {
			return nil, err
		}
		return x, nil
	}
	return nil, nil
}

func capacity(disk string) int64 {
	if size := number(first(`<capacityInBytes>(\d+)</capacityInBytes>`, disk)); size != 0 {
		return size
	}
	return number(first(`<capacityInKB>(\d+)</capacityInKB>`, disk)) * 1024
}

// DiskBytes adds up the capacity of the disks of a machine.
func (v *VSphere) DiskBytes(ctx context.Context, vm string) (float64, error) {
	text, err := v.call(ctx, soapTimeout, v.read("VirtualMachine", machineConfig, vm))
	if err != nil {
		return 0, err
	}
	if strings.Contains(text, "ManagedObjectNotFound") {
		return 0, missingMachine
	}
	total := 0.0
	for _, d := range devices(prop(text, "config.hardware.device"), "Disk") {
		total += float64(capacity(d[1]))
	}
	return total, nil
}

// DiskBytes adds up the size of the disks of a machine.
func (x *XAPI) DiskBytes(ctx context.Context, id string) (float64, error) {
	vm, err := x.machine(ctx, id)
	if err != nil {
		return 0, err
	}
	total := 0.0
	for _, ref := range items(vm["VBDs"]) {
		var drive, disk object
		if err := x.Call(ctx, &drive, "VBD.get_record", ref); err != nil {
			return 0, err
		}
		image := str(drive["VDI"])
		if drive["type"] != "Disk" || loose.Truthy(drive["empty"]) || image == "" || image == noRef {
			continue
		}
		if err := x.Call(ctx, &disk, "VDI.get_record", image); err != nil {
			return 0, err
		}
		total += num(disk["virtual_size"])
	}
	return total, nil
}

// Close ends the session.
func (x *XAPI) Close(ctx context.Context) { x.close(ctx) }

// Endpoint is where a disk is downloaded from.
type Endpoint struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

func (e Endpoint) String() string { return e.Host + ":" + strconv.Itoa(e.Port) }

const mostEndpoints = 8

// ExportEndpoints asks for an export of a machine that is off, reads where its
// disks would come from, and gives the export up again. Nothing is copied.
func (v *VSphere) ExportEndpoints(ctx context.Context, vm string) ([]Endpoint, error) {
	// The export must be given up also when the caller leaves while it starts.
	kept := context.WithoutCancel(ctx)
	lease, err := v.Export(kept, vm, "")
	if err != nil {
		return nil, err
	}
	defer v.AbortExport(kept, lease, "")
	files, err := v.ExportFiles(ctx, lease)
	return EndpointsOf(files), err
}

// Address is the form of a host name or address that may go into a command.
var Address = pattern(`^[A-Za-z0-9.:_-]{1,253}$`)

// EndpointsOf are the addresses of the disks of an export, or all it has when
// none is marked as a disk.
func EndpointsOf(files []ExportFile) []Endpoint {
	var disks, all []Endpoint
	for _, f := range files {
		u, err := url.Parse(f.URL)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" {
			continue
		}
		e := Endpoint{strings.ToLower(u.Hostname()), 443}
		if u.Scheme == "http" {
			e.Port = 80
		}
		if p := u.Port(); p != "" {
			e.Port, _ = strconv.Atoi(p)
		}
		if !Address.MatchString(e.Host) || e.Port < 1 || e.Port > 65535 {
			continue
		}
		if all = append(all, e); f.Disk {
			disks = append(disks, e)
		}
	}
	if disks == nil {
		disks = all
	}
	var out []Endpoint
	for _, e := range disks {
		if len(out) < mostEndpoints && !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

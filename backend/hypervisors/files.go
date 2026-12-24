package hypervisors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// What a migration needs of a Hyper-V host and of Nutanix, whose disks are
// migrated as files.

// Size is what a new machine takes over from its source. Zero and "" mean not
// known, and a network card without a usable address has "".
type Size struct {
	Of              string // for the user
	Cores, MemoryMB int
	MACs            []string
}

func (s Size) known() bool { return s.Cores != 0 || s.MemoryMB != 0 || len(s.MACs) > 0 }

// macOf writes a hardware address as Proxmox does, or returns "" for one that
// no network card can have.
func macOf(v any) string {
	hex := strings.ToUpper(strings.NewReplacer(":", "", "-", "").Replace(str(v)))
	if !pattern(`^[0-9A-F][02468ACE][0-9A-F]{10}$`).MatchString(hex) || hex == "000000000000" {
		return ""
	}
	return strings.TrimSuffix(pattern(`..`).ReplaceAllString(hex, "$0:"), ":")
}

func whole(n float64) int { return int(loose.Round(max(n, 0), 0)) }

// HyperV is a Hyper-V host.
type HyperV struct{ w *winRM }

// DialHyperV returns the host. It sends nothing.
func DialHyperV(s Source) HyperV { return HyperV{newWinRM(s)} }

// Close ends the connections.
func (h HyperV) Close() { h.w.remote.close() }

const readyScript = `$vm = Get-VM -Id %s
      if (-not $vm) { throw "VM not found: %s" }
      @{
        State = [int]$vm.State
        CheckpointCount = @(Get-VMSnapshot -VM $vm -ErrorAction SilentlyContinue).Count
      } | ConvertTo-Json -Compress`

// ask runs a script whose last two values are the machine.
func (h HyperV) ask(ctx context.Context, id, script string, values ...any) (any, error) {
	if !hypervID.MatchString(id) {
		return nil, failed("Invalid VM ID format: %s", id)
	}
	out, err := h.w.run(ctx, strings.TrimSpace(fmt.Sprintf(script, append(values, psQuote(id), id)...)))
	if err != nil {
		return nil, err
	}
	return parsePowerShell(out)
}

// State returns the state of a machine, such as "Off", and how many
// checkpoints it has.
func (h HyperV) State(ctx context.Context, id string) (state string, checkpoints int, err error) {
	v, err := h.ask(ctx, id, readyScript)
	if err != nil {
		return "", 0, err
	}
	return hypervState(at(v, "State")), int(num(at(v, "CheckpointCount"))), nil
}

// Machine returns the size of a machine, and its disks as a node sees them that
// has mounted the share.
func (h HyperV) Machine(ctx context.Context, id, share string) (*Size, []string, error) {
	v, err := h.ask(ctx, id, hypervVMScript, sharePath(share))
	if err != nil {
		return nil, nil, err
	}
	vm := readHypervVM(v, str(at(v, "SharePath")))
	size := Size{Of: "Hyper-V", Cores: whole(vm.cpus), MemoryMB: whole(vm.memory)}
	for _, n := range several(at(v, "Nics")) {
		size.MACs = append(size.MACs, macOf(at(n, "MacAddress")))
	}
	return size.orNone(), vm.mounts, nil
}

func (s Size) orNone() *Size {
	if !s.known() {
		return nil
	}
	return &s
}

// Prism is Nutanix Prism Central.
type Prism struct{ p prism }

// DialPrism returns Prism Central. It sends nothing.
func DialPrism(s Source) Prism { return Prism{newPrism(s)} }

// Close ends the connections.
func (n Prism) Close() { n.p.remote.close() }

// Auth is the value of the header that signs in.
func (n Prism) Auth() string { return n.p.auth }

func (n Prism) entity(ctx context.Context, id string) (object, error) {
	if !prismID.MatchString(id) {
		return nil, failed("Invalid VM reference")
	}
	return n.p.call(ctx, http.MethodGet, "/vms/"+id, nil)
}

// Machine returns the size of a machine.
func (n Prism) Machine(ctx context.Context, id string) (*Size, error) {
	v, err := n.entity(ctx, id)
	if err != nil {
		return nil, err
	}
	vm := readPrismVM(v)
	size := Size{Of: "Nutanix", Cores: whole(vm.cpus), MemoryMB: whole(vm.memory)}
	for _, c := range items(pick(at(v, "status", "resources", "nic_list"), at(v, "spec", "resources", "nic_list"))) {
		size.MACs = append(size.MACs, macOf(at(c, "mac_address")))
	}
	return size.orNone(), nil
}

// PrismDisk is a disk of a machine, or of a volume group that it uses.
type PrismDisk struct {
	ID    string
	Group bool
	Size  int64
}

// Disks returns the disks of a machine. Unlike the page of a machine, and
// unlike Node, it leaves none out: a disk that cannot be read is an error.
func (n Prism) Disks(ctx context.Context, id string) ([]PrismDisk, error) {
	v, err := n.entity(ctx, id)
	if err != nil {
		return nil, err
	}
	var groups map[string]any
	var out []PrismDisk
	for _, d := range items(pick(at(v, "status", "resources", "disk_list"), at(v, "spec", "resources", "disk_list"))) {
		group := str(at(d, "volume_group_reference", "uuid"))
		switch kind := at(d, "device_properties", "device_type"); {
		case kind == "CDROM":
		case kind == "VOLUME_GROUP" && group != "":
			if groups == nil {
				groups = map[string]any{}
				found, err := n.p.call(ctx, http.MethodPost, "/volume_groups/list", object{"kind": "volume_group", "length": 100})
				if err != nil {
					return nil, err
				}
				for _, g := range items(found["entities"]) {
					groups[str(at(g, "metadata", "uuid"))] = g
				}
			}
			if groups[group] == nil {
				return nil, failed("The machine uses the volume group %s, which Prism Central does not list", group)
			}
			for _, inner := range items(pick(at(groups[group], "status", "resources", "disk_list"), at(groups[group], "spec", "resources", "disk_list"))) {
				out = append(out, PrismDisk{str(at(inner, "uuid")), true, int64(prismSize(inner))})
			}
		default:
			out = append(out, PrismDisk{str(at(d, "data_source_reference", "uuid"), at(d, "uuid"), at(d, "device_properties", "disk_address", "device_uuid")), false, int64(prismSize(d))})
		}
	}
	return out, nil
}

// CreateImage copies a disk to an image, from which it can be downloaded. task
// may be "".
func (n Prism) CreateImage(ctx context.Context, disk, name string) (image, task string, err error) {
	v, err := n.p.call(ctx, http.MethodPost, "/images", object{
		"spec":     object{"name": name, "resources": object{"image_type": "DISK_IMAGE", "data_source_reference": object{"kind": "vm_disk", "uuid": disk}}},
		"metadata": object{"kind": "image"},
	})
	if err != nil {
		return "", "", err
	}
	image = str(at(v, "metadata", "uuid"))
	if !prismID.MatchString(image) {
		raw, _ := json.Marshal(v)
		return "", "", failed("Failed to create disk image: no UUID in response %s", head(string(raw), 500))
	}
	return image, str(at(v, "status", "execution_context", "task_uuid")), nil
}

const (
	prismTaskTime  = 10 * time.Minute
	prismTaskEvery = 3 * time.Second
)

// Await waits for a task. between is called before each wait and ends it with
// an error.
func (n Prism) Await(ctx context.Context, task string, between func(time.Duration) error) error {
	if !prismID.MatchString(task) {
		return failed("Invalid task reference")
	}
	for start := time.Now(); time.Since(start) < prismTaskTime; {
		v, err := n.p.call(ctx, http.MethodGet, "/tasks/"+task, nil)
		if err != nil {
			return err
		}
		switch str(at(v, "status"), at(v, "progress_status")) {
		case "SUCCEEDED", "COMPLETE":
			return nil
		case "FAILED", "ABORTED":
			return failed("Nutanix task %s failed: %s", task, either(str(at(v, "error_detail"), at(v, "error_code")), "unknown error"))
		}
		if err := between(prismTaskEvery); err != nil {
			return err
		}
	}
	return failed("Nutanix task %s timed out after %.0fs", task, prismTaskTime.Seconds())
}

// ImageURL is where an image is downloaded from.
func (n Prism) ImageURL(image string) string {
	return n.p.url + "/api/nutanix/v3/images/" + image + "/file"
}

// DeleteImage removes an image. One that is gone is no error.
func (n Prism) DeleteImage(ctx context.Context, image string) error {
	res, _, err := n.p.remote.send(ctx, 30*time.Second, http.MethodDelete, n.p.url+"/api/nutanix/v3/images/"+image, map[string]string{"Authorization": n.p.auth, "Content-Type": "application/json", "Accept": "application/json"}, "")
	if err == nil && !good(res) && res.StatusCode != http.StatusNotFound {
		err = failed("Nutanix API DELETE /images/%s failed: %s", image, res.Status)
	}
	return err
}

package migrations

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// What the engine takes from the checks of this package. A migration looks at a
// node in the same way as the dialog that starts it.

// Node is a node of the target of a warm migration.
type Node struct{ n node }

// OnNode is the node at an address.
func OnNode(c *api.Call, conn proxmox.Connection, name string, at nodessh.Target) Node {
	return Node{node{c, name, conn, at, nodessh.OpMigrateWarm}}
}

// Library returns the file of the library that reads the disks of VMware, or
// says why the node is not ready. label names what is in the folder.
func (n Node) Library(ctx context.Context, folder string) (file, label, in string, err error) {
	in, label = cmp.Or(folder, kitFolder), "VDDK"
	if in == kitFolder {
		label = "OpenVDDK " + kitVersion
	}
	r, err := n.n.library(ctx, in)
	if err == nil && !r.OK {
		err = errors.New(cmp.Or(r.Error, "VDDK preflight failed"))
	}
	return r.Library, label, in, err
}

// BlockTools says what the node lacks to read the disks of a pool.
func (n Node) BlockTools(ctx context.Context) error {
	r, err := n.n.blockTools(ctx)
	switch {
	case err != nil:
		return err
	case r.Error != "":
		return errors.New(r.Error)
	case !r.OK:
		return errors.New("Proxmox node is missing the NBD tooling for warm migration (" + strings.Join(r.Missing, ", ") + "). Install with: apt install nbdkit nbd-client libnbd-bin")
	}
	return nil
}

// Reaches tries the address that a copy reads from, and the vCenter that takes
// the login, or "". It returns the ports it tried. label names the address.
func (n Node) Reaches(ctx context.Context, address, vcenter, label string) (ports string, err error) {
	p := copyPath{address, vcenter}
	r, err := n.n.probe(ctx, p)
	if err != nil {
		return "", err
	}
	if r.Error != "" {
		return "", errors.New("Could not probe " + address + " (" + label + ") from the Proxmox node: " + r.Error)
	}
	list := func(ports []int) string {
		ports = slices.Sorted(slices.Values(ports))
		return strings.ReplaceAll(strings.Trim(fmt.Sprint(ports), "[]"), " ", " and ")
	}
	var why []string
	if v := r.vcenterClosed(); v != nil {
		if v.Resolved {
			why = append(why, "The Proxmox node cannot reach the vCenter "+v.Host+" on port 443, where the VDDK on the node logs in: open the route and the firewall from the node to the vCenter.")
		} else {
			why = append(why, "The Proxmox node cannot resolve the vCenter name "+v.Host+", which the VDDK on the node logs in to: add it to the node's DNS or /etc/hosts.")
		}
	}
	if closed := r.closed(); len(closed) > 0 {
		why = append(why, "The Proxmox node cannot reach "+address+" ("+label+") on port "+list(closed)+". The copy goes through this VMkernel adapter: route the node to that network, open the ESXi firewall for it, or pick another adapter.")
	}
	if why != nil {
		return "", errors.New(strings.Join(why, " "))
	}
	return list(p.ports()), nil
}

// Adapter finds the adapter with a name, or the usual one without a name. ok is
// false when it has no address.
func Adapter(at hypervisors.CopyInterfaces, device string) (vmk hypervisors.VMK, ok bool) {
	return adapterOf(at, device)
}

// JudgeSource says whether the library of a node can read a vSphere. An error
// means that it cannot.
func JudgeSource(version, library string) (warning string, err error) {
	switch v := judgeSource(version, library); {
	case v == nil:
		return "", nil
	case v.Blocked:
		return "", errors.New(v.Message)
	default:
		return v.Message, nil
	}
}

// Both print what the functions below read.
const (
	ConversionProbe = conversionProbe
	SpaceProbe      = spaceProbe
)

// Workspace is a folder on a node for a conversion.
type Workspace struct {
	Folder string // "" when the node did not tell
	Short  string // what is missing there, or ""
}

// WorkspaceIn picks the folder. elsewhere says that the changed blocks of the
// machine do not go there.
func WorkspaceIn(output string, elsewhere bool) Workspace {
	w := workspaceIn(output, elsewhere)
	if w == nil {
		return Workspace{}
	}
	if w.OK {
		return Workspace{Folder: w.Folder}
	}
	return Workspace{w.Folder, w.Folder + " on the target node has " + sized(w.Free) + " free and the guest conversion needs " + sized(w.Required)}
}

func sized(bytes float64) string {
	if bytes >= gibibyte {
		return loose.Fixed(bytes/gibibyte, 1) + " GB"
	}
	return fmt.Sprintf("%d MB", int64(bytes/mebibyte))
}

// FullFolder says which folder for conversions is full, or "".
func FullFolder(output string) string {
	free, _ := roomIn(output)
	for _, folder := range []string{"/var/tmp", "/tmp"} {
		if n, known := free[folder]; known && n < 64*mebibyte {
			return folder + " on the target node is full (" + sized(n) + " free)"
		}
	}
	return ""
}

// Lacks names what a node lacks to convert a guest.
func Lacks(output string, windows bool) []string { return lacks(output, windows) }

var newWindowsForm = regexp.MustCompile(`(?i)windows\s+server\s+2025|\bwin2k25\b`)

// Unconvertible says why the virt-v2v of a node cannot convert a Windows with a
// name, or "".
func Unconvertible(output, system string) string {
	c := converterIn(output)
	if c.Knows == nil || slices.Contains(*c.Knows, newWindows) || !newWindowsForm.MatchString(system) {
		return ""
	}
	return strings.TrimSpace("virt-v2v "+c.Version) + " on this node does not support Windows Server 2025 (support starts with virt-v2v 2.7.2): it installs no VirtIO driver in this guest, although the VirtIO ISO holds them. After the first boot, install virtio-win-guest-tools.exe from the VirtIO ISO in the guest, then move its disks to VirtIO SCSI and its NICs to VirtIO"
}

// TestRequest is what an operator asked a test to use.
type TestRequest = testRequest

// ReadTest reads the request of a test from the row of a job.
func ReadTest(v any) (TestRequest, error) {
	o, _ := v.(object)
	return readTestRequest(o)
}

// IntervalOf is how many seconds a job waits between two copies: its own value,
// or that of its source.
func IntervalOf(ctx context.Context, db authz.Querier, tenant, source string, own any) int {
	if n := intervalOf(own); n != 0 {
		return n
	}
	n, _, err := sourceIntervalOf(ctx, db, tenant, source)
	if err != nil {
		return defaultInterval
	}
	return n
}

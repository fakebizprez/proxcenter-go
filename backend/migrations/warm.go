package migrations

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// The release of OpenVDDK that a node gets. openvddk.sh holds the same values,
// and the checksum of the whole kit.
const (
	kitVersion = "0.7.5"
	kitFolder  = "/usr/lib/openvddk"
	kitFile    = "libvixDiskLib.so.8.0.3"
	kitFileSum = "d8256c7a19712a27f53702402250c9c52c97a1231479b0b398f57be3f401443b"
)

// readiness says whether a node can copy from the source of a warm migration.
type readiness struct {
	OK          bool     `json:"ok"`
	Missing     []string `json:"missing"`
	Error       string   `json:"error,omitempty"`
	Debian      *int     `json:"debianMajor,omitempty"`
	Library     string   `json:"vddkLib,omitempty"` // the file nbdkit ends up with
	Folder      string   `json:"libdir,omitempty"`
	Unsupported bool     `json:"osUnsupported,omitempty"`
	Outdated    bool     `json:"openvddkOutdated,omitempty"`
}

// libraryProbe looks for what a copy from VMware needs. folder holds the
// library.
func libraryProbe(folder string) string {
	lib := nodessh.Quote(folder)
	return strings.Join([]string{
		`echo "nbdkit=$(command -v nbdkit || echo MISSING)"`,
		`echo "nbd-client=$(command -v nbd-client || echo MISSING)"`,
		`echo "vddk-plugin=$(find /usr/lib /usr/lib64 -name 'nbdkit-vddk-plugin.so' 2>/dev/null | head -1)"`,
		`echo "vddk-lib=$(ls ` + lib + `/lib64/libvixDiskLib.so* 2>/dev/null | head -1)"`,
		// nbdkit loads the name that ends with .so.8, and the file behind it has
		// the real version.
		`echo "vddk-real=$(readlink -f ` + lib + `/lib64/libvixDiskLib.so.8 2>/dev/null || readlink -f ` + lib + `/lib64/libvixDiskLib.so 2>/dev/null)"`,
		`echo "openvddk-sha=$(grep -qs OpenVDDK ` + lib + `/NOTICE && sha256sum ` + lib + `/lib/` + kitFile + ` 2>/dev/null | cut -d' ' -f1)"`,
		`echo "debian-major=$(. /etc/os-release 2>/dev/null; echo "$VERSION_ID" | cut -d. -f1)"`,
	}, "; ")
}

func libraryIn(output, folder string) readiness {
	has := map[string]string{}
	for line := range strings.Lines(output) {
		if key, value, ok := strings.Cut(line, "="); ok && key != "" {
			has[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	r := readiness{Missing: []string{}, Library: has["vddk-real"], Folder: folder}
	for _, part := range []string{"nbdkit", "nbd-client", "vddk-plugin", "vddk-lib"} {
		if has[part] == "" || has[part] == "MISSING" {
			r.Missing = append(r.Missing, part)
		}
	}
	if n, ok := whole(has["debian-major"]); ok {
		major := int(n)
		r.Debian = &major
	}
	sum := has["openvddk-sha"]
	switch {
	// Another folder holds a library of the operator, whatever it is.
	case len(r.Missing) == 0 && folder == kitFolder && sum != "" && sum != kitFileSum:
		r.Missing, r.Outdated = []string{"OpenVDDK " + kitVersion}, true
		r.Error = `The OpenVDDK library in ` + folder + ` is not the release ProxCenter uses (OpenVDDK ` + kitVersion + `): "Prepare this node" updates it.`
	case len(r.Missing) == 0:
		r.OK = true
	// Older releases have no package of the plugin.
	case r.Debian != nil && *r.Debian < 13:
		r.Library, r.Unsupported = "", true
		r.Error = fmt.Sprintf("Warm migration needs Proxmox VE 9: this node runs Debian %d (Proxmox VE %d), and nbdkit-plugin-vddk is only packaged from Debian 13 on.", *r.Debian, *r.Debian-4)
	default:
		r.Library = ""
		var hints []string
		for _, part := range r.Missing {
			hints = append(hints, part+": "+hint(part, folder))
		}
		r.Error = "VDDK warm-migration preflight failed on the Proxmox node (libdir " + folder + "). Missing: " + strings.Join(r.Missing, ", ") + ". " + strings.Join(hints, "; ")
	}
	return r
}

func hint(part, folder string) string {
	switch part {
	case "nbdkit", "nbd-client":
		return "apt install " + part
	case "vddk-plugin":
		return "nbdkit-plugin-vddk is in Debian contrib; enable contrib in the node's apt sources, then: apt install nbdkit-plugin-vddk"
	}
	kit := "install OpenVDDK " + kitVersion + ` under <libdir> ("Prepare this node" does it), with libvixDiskLib.so.8 reachable as <libdir>/lib64/libvixDiskLib.so.8`
	if folder == kitFolder {
		return kit
	}
	return kit + "; or install the Broadcom VDDK under <libdir>/lib64 (libvixDiskLib.so*); for VDDK 9.x, symlink libvixDiskLib.so.8 -> the installed .so.9 (nbdkit 1.42 dlopens the so.8 SONAME), or ship VDDK 8.0.x"
}

func (n node) library(ctx context.Context, folder string) (readiness, error) {
	r, err := n.run(ctx, libraryProbe(folder), 0)
	if err != nil {
		return readiness{}, err
	}
	if !r.Success {
		return readiness{Missing: []string{}, Error: "VDDK preflight probe could not run on " + n.at.String() + ": " + said(r, "")}, nil
	}
	return libraryIn(r.Output, folder), nil
}

// blockTools are what a copy from an XCP-ng pool needs, in the order they are
// looked for.
var blockTools = []struct{ name, test string }{
	{"nbdkit", "command -v nbdkit >/dev/null 2>&1"},
	{"nbdkit-nbd-plugin", "nbdkit nbd --version >/dev/null 2>&1"},
	{"nbd-client", "command -v nbd-client >/dev/null 2>&1"},
	{"nbdinfo", "command -v nbdinfo >/dev/null 2>&1"},
	{"nbd-module", "(modprobe nbd 2>/dev/null; test -e /dev/nbd0)"},
}

func (n node) blockTools(ctx context.Context) (readiness, error) {
	line := ""
	for _, t := range blockTools {
		line = join(line, t.test+" && echo "+t.name+"=ok || echo "+t.name+"=missing")
	}
	r, err := n.run(ctx, line, 0)
	if err != nil {
		return readiness{}, err
	}
	found := readiness{Missing: []string{}}
	if !r.Success {
		found.Error = "NBD preflight probe could not run on " + n.at.String() + ": " + said(r, "")
		return found, nil
	}
	for _, t := range blockTools {
		if !prints(r.Output, t.name+"=ok") {
			found.Missing = append(found.Missing, t.name)
		}
	}
	found.OK = len(found.Missing) == 0
	return found, nil
}

// converter is the virt-v2v of a node. Which releases of Windows it knows does
// not follow from its version, so the names are looked for in the program.
type converter struct {
	Version  string    `json:"version,omitempty"`
	Knows    *[]string `json:"knows,omitempty"` // nil when nobody looked
	Backport bool      `json:"backport,omitempty"`
}

const (
	backportVersion = "2.6.0-1+deb13u1~proxcenter1"
	newWindows      = "2k25" // the name of Windows Server 2025 in virt-v2v

	// backportFits tests whether the node has the virt-v2v that the build with
	// support for Windows Server 2025 replaces.
	backportFits = `( . /etc/os-release && [ "$VERSION_CODENAME" = trixie ] ) && [ "$(dpkg --print-architecture)" = amd64 ] && test -x /usr/bin/virt-v2v-in-place && ` +
		`! grep -aqF ` + newWindows + ` /usr/bin/virt-v2v-in-place && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' virt-v2v 2>/dev/null)" lt "` + backportVersion + `"`

	converterProbe = `v=$(virt-v2v-in-place --version 2>/dev/null | awk '{print $2; exit}'); test -n "$v" && echo "v2v-version=$v"; ` +
		`test -f /usr/bin/virt-v2v-in-place && echo v2v-probed && for m in ` + newWindows + `; do grep -aqF "$m" /usr/bin/virt-v2v-in-place && echo "v2v-knows=$m"; done; ` +
		backportFits + ` && echo v2v-backport`

	conversionProbe = `test -x /usr/bin/virt-v2v-in-place && echo v2v-in-place; test -f ` + driverISO + ` && echo virtio-win; ` +
		`( test -f /usr/share/virt-tools/rhsrvany.exe || test -f /usr/share/virt-tools/pvvxsvc.exe ) && echo srvany; ` +
		`command -v qemu-nbd >/dev/null && command -v nbd-client >/dev/null && nbdkit --filter=nozero nbd --version >/dev/null 2>&1 && echo nbd-chain; ` +
		converterProbe + "; " + spaceProbe + "; true"
	spaceProbe = `for d in /var/tmp /tmp; do df -P -B1 "$d" 2>/dev/null | awk -v d="$d" 'NR==2{print "v2v-space=" d "," $4 "," $6}'; done`
)

func converterIn(output string) converter {
	var c converter
	words := strings.Fields(output)
	knows := []string{}
	for _, w := range words {
		if v, ok := strings.CutPrefix(w, "v2v-version="); ok && c.Version == "" {
			c.Version = v
		}
		if name, ok := strings.CutPrefix(w, "v2v-knows="); ok {
			knows = append(knows, name)
		}
	}
	if slices.Contains(words, "v2v-probed") {
		c.Knows = &knows
	}
	c.Backport = slices.Contains(words, "v2v-backport")
	return c
}

// workspace is where a conversion can work on the node.
type workspace struct {
	OK       bool    `json:"ok"`
	Folder   string  `json:"dir"`
	Free     float64 `json:"freeBytes"`
	Required float64 `json:"requiredBytes"`
}

var spaceLine = regexp.MustCompile(`^v2v-space=(/var/tmp|/tmp),(\d+),(\S+)$`)

// roomIn reads the free bytes and the mount point of the folders for a
// conversion.
func roomIn(output string) (free map[string]float64, mount map[string]string) {
	free, mount = map[string]float64{}, map[string]string{}
	for _, w := range strings.Fields(output) {
		if m := spaceLine.FindStringSubmatch(w); m != nil {
			free[m[1]], _ = strconv.ParseFloat(m[2], 64)
			mount[m[1]] = m[3]
		}
	}
	return free, mount
}

const mebibyte = 1 << 20

// workspaceIn picks the folder for a conversion. virt-v2v wants 2 GiB in
// /var/tmp, the changed blocks of the machine take up to 3 GiB there or in
// /tmp unless they go elsewhere, and /tmp must have room for sockets. It is nil
// when the node did not tell about both.
func workspaceIn(output string, elsewhere bool) *workspace {
	const own, sockets = 2 * gibibyte, 64 * mebibyte
	changes := 3.0 * gibibyte
	if elsewhere {
		changes = 0
	}
	free, mount := roomIn(output)
	if len(free) < 2 {
		return nil
	}
	big, small := free["/var/tmp"], free["/tmp"]
	switch {
	case small < sockets:
		return &workspace{false, "/tmp", small, sockets}
	case big < own+changes && big >= own && mount["/tmp"] != mount["/var/tmp"] && small >= changes+sockets:
		return &workspace{true, "/tmp", small, changes + sockets}
	}
	return &workspace{big >= own+changes, "/var/tmp", big, own + changes}
}

// conversion says what a node lacks to convert a machine at the end of a warm
// migration. It is a hint: without it the machine keeps its old hardware.
type conversion struct {
	Linux     []string   `json:"linux"`
	Windows   []string   `json:"windows"`
	Converter *converter `json:"virtV2v,omitempty"`
	Space     *workspace `json:"space,omitempty"`
	Error     string     `json:"error,omitempty"`
}

// lacks names what a node lacks to convert a guest.
func lacks(output string, windows bool) (missing []string) {
	has := strings.Fields(output)
	if !slices.Contains(has, "v2v-in-place") {
		missing = append(missing, "virt-v2v-in-place (package virt-v2v)")
	}
	if windows && !slices.Contains(has, "virtio-win") {
		missing = append(missing, "the VirtIO drivers for Windows ("+driverISO+")")
	}
	if windows && !slices.Contains(has, "srvany") {
		missing = append(missing, "rhsrvany.exe (Windows first-boot helper)")
	}
	return missing
}

func (n node) conversion(ctx context.Context) (conversion, error) {
	r, err := n.run(ctx, conversionProbe, 0)
	if err != nil {
		return conversion{}, err
	}
	out := conversion{Linux: []string{}, Windows: []string{}}
	if !r.Success {
		out.Error = cmp.Or(r.Error, "probe failed")
		return out, nil
	}
	out.Linux, out.Windows = append(out.Linux, lacks(r.Output, false)...), append(out.Windows, lacks(r.Output, true)...)
	found := converterIn(r.Output)
	out.Converter, out.Space = &found, workspaceIn(r.Output, false)
	return out, nil
}

// oldestSource is the first vSphere that any library on Debian 13 can read.
const oldestSource = "6.5"

// supported is the first vSphere each generation of the library is made for.
var supported = map[int]string{7: "6.5", 8: "6.7", 9: "7.0"}

// verdict says whether the library of a node can read a source.
type verdict struct {
	Source     string `json:"sourceVersion"`
	Generation *int   `json:"vddkMajor,omitempty"`
	Min        string `json:"minVersion"`
	Oldest     string `json:"absoluteMin"`
	Blocked    bool   `json:"blocked"`
	Warning    bool   `json:"warning"`
	Message    string `json:"message"`
}

var (
	versionForm = regexp.MustCompile(`^\d+(\.\d+)*$`)
	generation  = regexp.MustCompile(`libvixDiskLib\.so\.(\d{1,4})(?:\.|$)`)
)

func older(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(x), len(y)) {
		var m, n int
		if i < len(x) {
			m, _ = strconv.Atoi(x[i])
		}
		if i < len(y) {
			n, _ = strconv.Atoi(y[i])
		}
		if m != n {
			return m < n
		}
	}
	return false
}

// judgeSource returns nil when nothing speaks against a source, also when its
// version is not known.
func judgeSource(version, library string) *verdict {
	v := &verdict{Source: strings.TrimSpace(version), Min: oldestSource, Oldest: oldestSource}
	if m := generation.FindStringSubmatch(library); m != nil {
		n, _ := strconv.Atoi(m[1])
		v.Generation, v.Min = &n, cmp.Or(supported[n], oldestSource)
	}
	if !versionForm.MatchString(v.Source) || !older(v.Source, v.Min) {
		return nil
	}
	if older(v.Source, oldestSource) {
		v.Blocked = true
		carries := ""
		if v.Generation != nil {
			carries = fmt.Sprintf(" (this node carries VDDK %d.x, supported from vSphere %s)", *v.Generation, v.Min)
		}
		v.Message = "Warm migration cannot read a vSphere " + v.Source + " source: the VDDK required on a Proxmox VE 9 node supports vSphere " + v.Oldest + " and later" + carries +
			". The disk copy would fail with an I/O error after zero bytes. Use a cold migration for this VM: it reads over HTTPS and does not use the VDDK."
		return v
	}
	v.Warning = true
	carries := ""
	if v.Generation != nil {
		carries = fmt.Sprintf("(%d.x) ", *v.Generation)
	}
	v.Message = "Source is vSphere " + v.Source + ", older than the vSphere " + v.Min + " this node's VDDK " + carries + "is supported against. The copy may fail with an I/O error on the first read; a cold migration is unaffected."
	return v
}

// folderForm is what may be named as the folder of the library.
var folderForm = regexp.MustCompile(`^/[^\x00-\x1f\x7f]{0,199}$`)

// warmCheck says whether a node is ready for a warm migration, and whether it
// reaches the source.
func warmCheck(c *api.Call, t target) (any, error) {
	folder := t.String("vddkLibdir")
	if v := t.Object["vddkLibdir"]; v != nil && v != "" && !folderForm.MatchString(folder) {
		return nil, bad("vddkLibdir must be an absolute path")
	}
	device, vm := t.String("copyVmk"), t.String("sourceVmId")
	mayLook := t.source != "" && c.Can("connection.view", authz.Connection(t.source)) == nil
	if t.Has("copyVmk") {
		if !adapterForm.MatchString(device) || !regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`).MatchString(vm) || t.source == "" {
			return nil, bad(`copyVmk must be a VMkernel device ("vmk0"), with sourceConnectionId and sourceVmId`)
		}
		if err := c.Can("connection.view", authz.Connection(t.source)); err != nil {
			return nil, err
		}
	}
	kind := ""
	if t.source != "" {
		var err error
		if kind, err = kindOf(c, t.source); err != nil {
			return nil, err
		}
	}
	n, err := runNode(c, t.conn, t.node)
	if err != nil {
		return nil, err
	}
	answer := struct {
		readiness
		Kind        string     `json:"kind"`
		Conversion  conversion `json:"guestConversion"`
		Installable bool       `json:"vddkSetupAvailable"`
		Space       *room      `json:"space,omitempty"`
		Copy        *reach     `json:"copy,omitempty"`
		Source      *verdict   `json:"source,omitempty"`
	}{Kind: "vddk", Installable: folder == ""}
	if storage := t.String("targetStorage"); storage != "" {
		if _, err := nodessh.StorageName(storage); err != nil {
			return nil, bad("Invalid targetStorage")
		}
		space := roomOn(c, t.conn, t.node, storage, max(0, number(t.Object["requiredDiskBytes"])))
		answer.Space = &space
	}
	ctx := c.Context()
	look := func() (err error) { answer.readiness, err = n.library(ctx, cmp.Or(folder, kitFolder)); return err }
	if kind == "xcpng" {
		answer.Kind, answer.Installable = "nbd", false
		look = func() (err error) { answer.readiness, err = n.blockTools(ctx); return err }
	}
	if err := both(look, func() (err error) { answer.Conversion, err = n.conversion(ctx); return err }); err != nil {
		return nil, err
	}
	if kind != "vmware" {
		return answer, nil
	}
	if device != "" || mayLook && machineForm.MatchString(vm) {
		if answer.Copy, err = tryAdapter(c, n, t.source, vm, device); err != nil {
			return nil, err
		}
	}
	s, known, err := openSource(c, t.source, "vmware")
	if err != nil || !known {
		return nil, cmp.Or(err, errNoConnection)
	}
	version, err := hypervisors.APIVersionOf(ctx, s)
	if err != nil {
		if _, err := told(err); err != nil {
			return nil, err
		}
	}
	if answer.Source = judgeSource(version, answer.Library); answer.Source != nil && answer.Source.Blocked {
		answer.OK = false
	}
	return answer, nil
}

// tryAdapter tries from a node the adapter a copy would use. The address comes
// from vSphere and never from the caller. Without the name of an adapter it is
// the usual one, and then a failure to look says nothing.
func tryAdapter(c *api.Call, n node, source, vm, device string) (*reach, error) {
	none := func(text string) *reach {
		if device == "" {
			return nil
		}
		return &reach{Ports: map[string]bool{}, Error: text}
	}
	s, _, err := openSource(c, source, "vmware")
	if err != nil {
		return nil, err
	}
	at, vcenter, err := hypervisors.CopyInterfacesOf(c.Context(), s, vm)
	if err != nil {
		text, err := told(err)
		return none(text), err
	}
	a, ok := adapterOf(at, device)
	if !ok {
		return none("VMkernel adapter " + device + " has no address on the source host"), nil
	}
	r, err := n.probe(c.Context(), copyPath{a.Address, vcenterOf(s, vcenter)})
	if err != nil || device == "" && r.Error != "" {
		return nil, err
	}
	if device == "" {
		r.Device = a.Device
	}
	return &r, nil
}

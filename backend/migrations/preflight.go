package migrations

import (
	"cmp"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// target is the node in the body of a check, which the caller may migrate to.
type target struct {
	loose.Object
	source, node string
	conn         proxmox.Connection
}

func targetOf(c *api.Call) (t target, err error) {
	if _, err := may(c); err != nil {
		return t, err
	}
	if t.Object, err = loose.Read(c.R.Body); err != nil {
		return t, bad("Invalid JSON body")
	}
	connection := t.String("targetConnectionId")
	t.source, t.node = t.String("sourceConnectionId"), t.String("targetNode")
	if connection == "" || t.node == "" {
		return t, bad("Missing required fields: targetConnectionId, targetNode")
	}
	if _, err := nodessh.NodeName(t.node); err != nil {
		return t, bad("Invalid node name")
	}
	ends := []string{connection}
	if t.source != "" {
		ends = append(ends, t.source)
	}
	if err := owns(c, ends...); err != nil {
		return t, err
	}
	if err := mayMove(c, t.source, connection, t.node); err != nil {
		return t, err
	}
	t.conn, err = c.PVE(connection)
	return t, err
}

func number(v any) float64 {
	n, ok := loose.Numeric(v)
	if !ok || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0
	}
	return n
}

// preflight answers what the dialog asks before a migration. Some of its
// actions install software on the node: see install.go.
func preflight(c *api.Call) error {
	t, err := targetOf(c)
	if err != nil {
		return err
	}
	var answer any
	switch action := t.String("action"); action {
	case "install", "install-virt-v2v-backport", "install-virtio-win":
		return install(c, t, action)
	case "check-virtio-win":
		answer, err = downloadProgress(c, t)
	case "cpu-levels":
		answer = object{"nodes": cpuLevels(c, t.conn)}
	case "storage-space":
		answer, err = storageRooms(c, t)
	case "cold-source-check":
		vm := t.String("sourceVmId")
		if t.source == "" || !machineForm.MatchString(vm) {
			return bad("sourceConnectionId and sourceVmId are required")
		}
		if err := c.Can("connection.view", authz.Connection(t.source)); err != nil {
			return err
		}
		answer, err = checkOneSource(c, t.conn, t.source, vm, t.node)
	case "warm-check":
		answer, err = warmCheck(c, t)
	default:
		answer, err = toolCheck(c, t)
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, answer)
}

// flags are what each level of x86-64 adds to a processor, from level 2 on.
var flags = [][]string{
	{"cx16", "lahf_lm", "popcnt", "sse4_1", "sse4_2", "ssse3"},
	{"avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "abm", "movbe", "xsave"},
	{"avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"},
}

// cpuLevel returns the highest level of x86-64 a processor runs, and what it
// lacks for level 3.
func cpuLevel(has []string) (level int, missing []string) {
	level, missing = 1, []string{}
	for i, needed := range flags {
		lacks := slices.DeleteFunc(slices.Clone(needed), func(f string) bool { return slices.Contains(has, f) })
		if len(lacks) == 0 && level == i+1 {
			level++
		}
		if i < 2 {
			missing = append(missing, lacks...)
		}
	}
	return level, missing
}

type cpuOf struct {
	Node    string   `json:"node"`
	Level   *int     `json:"level"` // nil when the node does not tell
	Missing []string `json:"missingV3"`
}

// cpuLevels asks every node of a cluster for its processor.
func cpuLevels(c *api.Call, conn proxmox.Connection) []cpuOf {
	nodes, err := proxmox.Get[[]struct{ Node, Status string }](c.Context(), c.Proxmox, conn, "/nodes")
	if err != nil {
		c.Log.Warn("cannot list the nodes for their processors", "connection", conn.ID, "error", err)
	}
	out := make([]cpuOf, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		out[i] = cpuOf{Node: n.Node, Missing: []string{}}
		if n.Status != "" && n.Status != "online" {
			continue
		}
		wg.Go(func() {
			status, err := proxmox.Get[struct {
				CPU struct{ Flags string } `json:"cpuinfo"`
			}](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(n.Node)+"/status")
			if err != nil || status.CPU.Flags == "" {
				return
			}
			level, missing := cpuLevel(strings.Fields(status.CPU.Flags))
			out[i].Level, out[i].Missing = &level, missing
		})
	}
	wg.Wait()
	return out
}

const mostDisks = 64

// storageRooms compares the free space of storages with what goes to each.
func storageRooms(c *api.Call, t target) (any, error) {
	list, _ := t.Object["needs"].([]any)
	if len(list) == 0 || len(list) > mostDisks {
		return nil, bad("needs must list 1 to 64 storages")
	}
	out := make([]room, len(list))
	for i, v := range list {
		need, _ := v.(map[string]any)
		name, _ := need["storage"].(string)
		if _, err := nodessh.StorageName(name); err != nil {
			return nil, bad("needs[].storage must be a storage name")
		}
		size, isNumber := need["requiredBytes"].(float64)
		if !isNumber || size < 0 {
			return nil, bad("needs[].requiredBytes of " + name + " must be a number of bytes, 0 or more")
		}
		out[i] = room{Storage: name, Required: size}
	}
	var wg sync.WaitGroup
	for i, r := range out {
		wg.Go(func() { out[i] = roomOn(c, t.conn, t.node, r.Storage, r.Required) })
	}
	wg.Wait()
	return object{"spaces": out}, nil
}

const (
	driverISO = "/usr/share/virtio-win/virtio-win.iso"
	pluginSO  = "ntfs-plugin-80000017.so"
	pluginTar = "zz-ntfs-3g-system-compression.tar.gz"
	gibibyte  = 1 << 30

	pluginCheck = `PLUGIN=$(ls /usr/lib/*/ntfs-3g/` + pluginSO + ` 2>/dev/null | head -1); SD=$(ls -d /usr/lib/*/guestfs/supermin.d 2>/dev/null | head -1); ` +
		`if [ -n "$PLUGIN" ] && [ -n "$SD" ] && [ -f "$SD/` + pluginTar + `" ]; then echo yes; else echo no; fi`
	// Every mount with room for a disk, without those in memory and shares of
	// Hyper-V.
	mounts = `df -B1 --output=target,avail,size,fstype | tail -n +2 | awk '$4 !~ /tmpfs|devtmpfs|squashfs|overlay/ && $1 !~ /^\/mnt\/hyperv/ && $1 != "/" && $2 > 1073741824 {print $1"|"$2"|"$3"|"$4}'`
)

// tools are what virt-v2v needs on a node. A tool without an error is not
// needed by every machine.
var tools = []struct{ field, command, missing string }{
	{"virtV2vInstalled", "which virt-v2v", "virt-v2v is not installed on the target node"},
	{"pvInstalled", "which pv", "pv (pipe viewer) is not installed on the target node"},
	{"nbdkitInstalled", "which nbdkit", "nbdkit is not installed on the target node (required for vSAN VM migration via virt-v2v -i disk)"},
	{"nbdcopyInstalled", "which nbdcopy", "nbdcopy (package libnbd-bin) is not installed on the target node (required for virt-v2v disk copy step)"},
	{"guestfsToolsInstalled", "test -f /usr/share/virt-tools/rhsrvany.exe -o -f /usr/share/virt-tools/pvvxsvc.exe && echo yes || echo no", "guestfs-tools is not installed (rhsrvany.exe missing, required for Windows VM conversion)"},
	{"ovmfInstalled", "test -f /usr/share/OVMF/OVMF_CODE_4M.fd -o -f /usr/share/OVMF/OVMF_CODE.fd && echo yes || echo no", "ovmf is not installed (required for UEFI guest migration — fails after disk copy with 'cannot find firmware for UEFI guests')"},
	{"ntfsCompressionPluginInstalled", pluginCheck, "ntfs-3g system-compression plugin is not installed (Windows guests using Compact OS fail with 'No root device found')"},
	{"virtioWinInstalled", "test -f " + driverISO + " && echo yes || echo no", ""},
	{"ntfsFixAvailable", "which ntfsfix && which qemu-nbd && echo yes || echo no", ""},
	{"virtCustomizeAvailable", "which virt-customize && echo yes || echo no", ""},
}

// found reports whether the command of a tool found it.
func found(command string, r nodessh.Result) bool {
	out := strings.TrimSpace(r.Output)
	if strings.HasSuffix(command, "echo no") || command == pluginCheck {
		return r.Success && strings.HasSuffix(out, "yes")
	}
	return r.Success && out != ""
}

type mount struct {
	Path  string  `json:"path"`
	Free  float64 `json:"availableBytes"`
	Total float64 `json:"totalBytes"`
	Kind  string  `json:"filesystem"`
}

var leadingNumber = regexp.MustCompile(`^\s*\d+`)

// whole reads the number a text starts with, as parseInt does.
func whole(s string) (n float64, ok bool) {
	n, err := strconv.ParseFloat(strings.TrimSpace(leadingNumber.FindString(s)), 64)
	return n, err == nil
}

// toolCheck looks for what a conversion with virt-v2v needs on the node.
func toolCheck(c *api.Call, t target) (any, error) {
	n, err := toolNode(c, t.conn, t.node)
	if err != nil {
		return nil, err
	}
	ctx := c.Context()
	need, problems := number(t.Object["requiredDiskBytes"]), []string{}
	answer := object{"ssh": false, "diskSpaceAvailableBytes": 0, "diskSpaceRequired": need, "diskSpaceSufficient": false}
	for _, tool := range tools[:8] {
		answer[tool.field] = false
	}
	first, err := n.run(ctx, "echo ok", 0)
	if err != nil {
		return nil, err
	}
	if !first.Success {
		answer["errors"] = []string{"SSH connectivity failed: " + cmp.Or(first.Error, "unknown error")}
		return answer, nil
	}
	answer["ssh"] = true

	const space = "df -B1 /tmp | tail -1 | awk '{print $4}'"
	results, errs := make([]nodessh.Result, len(tools)+1), make([]error, len(tools)+1)
	var wg sync.WaitGroup
	for i := range results {
		command := space
		if i < len(tools) {
			command = tools[i].command
		}
		wg.Go(func() { results[i], errs[i] = n.run(ctx, command, 0) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	for i, tool := range tools {
		is := found(tool.command, results[i])
		if answer[tool.field] = is; !is && tool.missing != "" {
			problems = append(problems, tool.missing)
		}
	}
	// Not together with the others: sshd drops a session when more than ten
	// begin at once.
	if answer["virtV2vInstalled"] == true {
		r, err := n.run(ctx, converterProbe+"; true", 0)
		if err != nil {
			return nil, err
		}
		if r.Success {
			answer["virtV2v"] = converterIn(r.Output)
		}
	}
	df := results[len(tools)]
	free, isSize := whole(df.Output)
	switch {
	case df.Success && isSize:
		answer["diskSpaceAvailableBytes"], answer["diskSpaceSufficient"] = free, free >= need
		if free < need {
			problems = append(problems, "Insufficient disk space on /tmp: "+gib(free)+" GB available, "+gib(need)+" GB required")
		}
	case df.Success && strings.TrimSpace(df.Output) != "":
		problems = append(problems, "Could not parse /tmp disk space: "+df.Output)
	default:
		problems = append(problems, "Failed to check /tmp disk space: "+cmp.Or(df.Error, "unknown error"))
	}
	answer["errors"] = problems

	list, err := n.run(ctx, mounts, 0)
	if err != nil {
		return nil, err
	}
	if places := mountsIn(list, free); places != nil {
		answer["tempStorages"] = places
	}
	if t.String("sourceType") != "hyperv" {
		return answer, nil
	}
	if _, err := n.run(ctx, "which mount.cifs", 0); err != nil { // Node asks and does nothing with it
		return nil, err
	}
	name := t.String("vmName")
	if name == "" {
		return answer, nil
	}
	files, err := n.run(ctx, `find /mnt/hyperv -iname "*`+regexp.MustCompile(`[^a-zA-Z0-9._-]`).ReplaceAllString(name, "*")+`*" \( -iname "*.vhdx" -o -iname "*.vhd" \) 2>/dev/null || true`, 0)
	if err != nil {
		return nil, err
	}
	var disks []string
	for line := range strings.Lines(files.Output) {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "/") {
			disks = append(disks, line)
		}
	}
	if disks != nil {
		answer["detectedDisks"] = disks
	}
	return answer, nil
}

// mountsIn reads where a disk can wait on its way, the largest first. A node
// with one disk has only /tmp.
func mountsIn(r nodessh.Result, free float64) []mount {
	var out []mount
	if r.Success {
		for line := range strings.Lines(strings.TrimSpace(r.Output)) {
			f := append(strings.Split(strings.TrimSuffix(line, "\n"), "|"), "", "", "")
			if f[0] == "" || f[1] == "" || f[2] == "" {
				continue
			}
			m := mount{Path: strings.TrimSpace(f[0]), Kind: strings.TrimSpace(f[3])}
			m.Free, _ = whole(f[1])
			m.Total, _ = whole(f[2])
			if m.Kind == "" {
				m.Kind = "unknown"
			}
			out = append(out, m)
		}
	}
	slices.SortStableFunc(out, func(a, b mount) int { return cmp.Compare(b.Free, a.Free) })
	if out == nil && free > gibibyte {
		out = []mount{{"/tmp", free, free, "rootfs"}}
	}
	return out
}

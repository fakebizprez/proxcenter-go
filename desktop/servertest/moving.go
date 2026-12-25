package servertest

import (
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/harness"
)

// Shell is the SSH server of the nodes of a cluster. It has what migrations need
// installed, or nothing of it.
type Shell struct {
	*harness.SSH
	Ready atomic.Bool
	// Percent is how far a download of the drivers for Windows is. At 100 it is
	// done.
	Percent atomic.Int32
}

// Shell adds an SSH server to a cluster and what a migration asks of it: a
// storage "fast" with block devices beside "local", and processors.
func (c *Cluster) Shell(t testing.TB) *Shell {
	t.Helper()
	s := &Shell{SSH: harness.NewSSH(t)}
	s.Ready.Store(true)
	s.ReplyWith(s.reply)
	storage := func(node, name, kind, content string, shared int) map[string]any {
		return map[string]any{"id": "storage/" + node + "/" + name, "type": "storage", "node": node, "storage": name, "status": "available", "plugintype": kind, "content": content, "shared": shared, "disk": 100 << 30, "maxdisk": 1000 << 30}
	}
	resources := []any{map[string]any{"id": "node/pve1", "type": "node", "node": "pve1", "status": "online", "maxcpu": 16, "maxmem": 64 << 30, "cpu": 0.1, "mem": 16 << 30, "uptime": 864000}}
	for _, node := range []string{"pve1", "pve2"} {
		resources = append(resources, storage(node, "local", "dir", "images,rootdir,iso", 0), storage(node, "fast", "lvmthin", "images,rootdir", 0))
		at := "GET /nodes/" + node
		c.Answer(at+"/status", map[string]any{"cpuinfo": map[string]any{"flags": map[string]string{"pve1": "cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma abm movbe xsave", "pve2": "cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3"}[node]}, "memory": map[string]any{"available": 48 << 30, "total": 64 << 30, "used": 16 << 30, "free": 48 << 30}})
		c.Answer(at+"/storage/local/status", map[string]any{"avail": 50 << 30, "type": "dir", "shared": 0})
		c.Answer(at+"/storage/fast/status", map[string]any{"avail": 900 << 30, "type": "lvmthin", "shared": 0})
		c.Answer(at+"/storage", []any{
			map[string]any{"storage": "local", "type": "dir", "content": "images,rootdir,iso", "avail": 50 << 30, "total": 100 << 30, "used": 50 << 30, "active": 1, "enabled": 1},
			map[string]any{"storage": "fast", "type": "lvmthin", "content": "images,rootdir", "avail": 900 << 30, "total": 1000 << 30, "used": 100 << 30, "active": 1, "enabled": 1},
		})
		c.Answer(at+"/network", []any{map[string]any{"iface": "vmbr0", "type": "bridge", "active": 1}, map[string]any{"iface": "vmbr1", "type": "bridge", "active": 1}})
	}
	c.Answer("GET /cluster/resources", resources)
	c.Answer("GET /storage", []any{map[string]any{"storage": "local", "type": "dir", "content": "images,rootdir,iso"}, map[string]any{"storage": "fast", "type": "lvmthin", "content": "images,rootdir"}})
	c.Answer("GET /storage/fast", map[string]any{"storage": "fast", "type": "lvmthin"})
	c.Answer("GET /storage/local", map[string]any{"storage": "local", "type": "dir"})
	c.shell = s
	return s
}

// probe is a question whether an address answers.
var probe = regexp.MustCompile(`if timeout 5 (.*?)(?: 2>/dev/null| >/dev/null); then echo "([^"]*)"; else echo "([^"]*)"; fi`)

func (s *Shell) reply(command string) harness.SSHReply {
	out := func(text string) harness.SSHReply { return harness.SSHReply{Output: text} }
	either := func(ready, not string) harness.SSHReply {
		if s.Ready.Load() {
			return out(ready)
		}
		return out(not)
	}
	if all := probe.FindAllStringSubmatch(command, -1); all != nil {
		var lines strings.Builder
		for _, p := range all {
			lines.WriteString(p[2] + "\n")
		}
		return out(lines.String())
	}
	tool, asks := strings.CutPrefix(command, "which ")
	switch {
	case command == "echo ok":
		return out("ok\n")
	case strings.HasPrefix(command, "hostname"):
		return out("pve1\n")
	case strings.Contains(command, "/etc/pve/nodes/*/qemu-server/*.conf"): // the addresses of all cards
		return out("/etc/pve/nodes/pve1/qemu-server/100.conf:net0: virtio=BC:24:11:00:00:01,bridge=vmbr0\n")
	case strings.HasPrefix(command, "find /mnt/hyperv"):
		return out("/mnt/hyperv/cafe/cafe.vhdx\n")
	case strings.Contains(command, "echo RUNNING"):
		if s.Percent.Load() >= 100 {
			return out("0\n")
		}
		return out("RUNNING\n")
	case strings.HasPrefix(command, "stat -c"):
		return out("700000000\n")
	case strings.Contains(command, "apt-get") || strings.Contains(command, "nohup"): // an installation
		s.Ready.Store(true)
		return out("done\n")
	case strings.Contains(command, "nbdkit-nbd-plugin"):
		return either("nbdkit=ok\nnbdkit-nbd-plugin=ok\nnbd-client=ok\nnbdinfo=ok\nnbd-module=ok\n", "nbdkit=ok\nnbdkit-nbd-plugin=missing\nnbd-client=ok\nnbdinfo=missing\n")
	case strings.Contains(command, "vddk-plugin="):
		return either("nbdkit=/usr/bin/nbdkit\nnbd-client=/usr/sbin/nbd-client\nvddk-plugin=/usr/lib/nbdkit-vddk-plugin.so\nvddk-lib=/usr/lib/openvddk/lib64/libvixDiskLib.so\nvddk-real=/usr/lib/openvddk/lib/libvixDiskLib.so.8.0.3\nopenvddk-sha=d8256c7a19712a27f53702402250c9c52c97a1231479b0b398f57be3f401443b\ndebian-major=13\n",
			"nbdkit=/usr/bin/nbdkit\nnbd-client=MISSING\nvddk-plugin=\nvddk-lib=\nvddk-real=\nopenvddk-sha=\ndebian-major=13\n")
	case strings.Contains(command, "v2v-in-place"):
		return either("v2v-in-place\nvirtio-win\nsrvany\nnbd-chain\nv2v-version=2.6.0\nv2v-probed\nv2v-knows=2k25\nv2v-space=/var/tmp,6442450944,/\nv2v-space=/tmp,1073741824,/tmp\n",
			"v2v-version=2.6.0\nv2v-probed\nv2v-backport\nv2v-space=/var/tmp,1073741824,/\nv2v-space=/tmp,4294967296,/tmp\n")
	case strings.HasPrefix(command, "df -B1 /tmp"):
		return out("5368709120\n")
	case strings.HasPrefix(command, "df -B1 --output"):
		return out("/var/lib/vz|53687091200|107374182400|ext4\n")
	case asks && strings.Contains(tool, "&&"):
		return either("/usr/bin/x\nyes\n", "no\n")
	case asks:
		if s.Ready.Load() {
			return out("/usr/bin/" + tool + "\n")
		}
		return harness.SSHReply{Code: 1}
	case strings.HasPrefix(command, "test -f") || strings.HasPrefix(command, "PLUGIN="):
		return either("yes\n", "no\n")
	}
	return harness.SSHReply{Error: "the stand-in does not know this command", Code: 127}
}

// Migration puts a migration into the database, as the engine would leave it.
// set has the columns that differ from a cold copy that has begun, as SQL.
func Migration(t testing.TB, db *pgxpool.Pool, id, source, target string, set map[string]string) {
	t.Helper()
	columns := map[string]string{
		"source_vm_id": "'vm-1'", "source_vm_name": "'web'", "source_host": "'https://10.0.0.1'", "target_node": "'pve1'", "target_storage": "'fast'", "status": "'transferring'", "current_step": "'transferring'", "config": `'{"migrationType": "cold"}'`,
		"created_at": "now() AT TIME ZONE 'UTC' - interval '10 minutes'", "started_at": "now() AT TIME ZONE 'UTC' - interval '10 minutes'", "updated_at": "now() AT TIME ZONE 'UTC'",
	}
	for name, value := range set {
		columns[name] = value
	}
	names, values := "id, source_connection_id, target_connection_id", "$1, $2, $3"
	for name, value := range columns {
		names, values = names+", "+name, values+", "+value
	}
	if _, err := db.Exec(t.Context(), `INSERT INTO migration_jobs (`+names+`) VALUES (`+values+`)`, id, source, target); err != nil {
		t.Fatal(err)
	}
}

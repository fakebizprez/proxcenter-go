package harness

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/klauspost/compress/zstd"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// gfLab stands in for all a file restore touches: a cluster, a Backup Server,
// the guest agent of a machine and the SSH server of a guest. The calls and what
// the guest holds afterwards become part of the results.
type gfLab struct {
	t        testing.TB
	mu       sync.Mutex
	calls    []string
	checks   []string // reads of the guests of the cluster, which only Go does
	outputs  []gfOutput
	guest    *gfFiles // what the restore writes to
	shown    string   // the guest as it was in the last results
	port     *gfPort
	print    string // of the host key of the guest
	open     chan struct{}
	waiting  int  // downloads that wait for the gate
	windows  bool // the guest agent runs on Windows
	noAgent  bool
	blocked  bool // the agent does not run programs
	hostsAre []string
}

type gfOutput struct {
	Code     int
	Out, Err string
}

// gfPort is a port that is known only when the scenario runs.
type gfPort struct{ n int }

func (p *gfPort) MarshalJSON() ([]byte, error) { return json.Marshal(p.n) }

const (
	gfVolume = "pbs-a:backup/vm/100/2025-12-15T00:00:00Z"
	gfPass   = "guest-password"
	gfStage  = "/var/lib/.pxc-restore/job-AbCd1234"
	gfWinDir = `C:\Windows\Temp\pxc-restore-0123456789abcdef0123456789abcdef`
)

// gfStart adds the connections c-gf and c-gfb, which lead to the stand-in, and a
// vDC of acme there with the storage pbs-a.
func gfStart(port *gfPort, change func(*gfLab)) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		l := &gfLab{t: t, port: port, guest: newGfFiles(), hostsAre: []string{"192.168.7.5"}}
		l.listen()
		web := httptest.NewTLSServer(l)
		t.Cleanup(web.Close)
		local := strings.Replace(web.URL, "127.0.0.1", "localhost", 1)
		s.mask.hide(web.URL, "<gf by address>")
		s.AddStandIn("gf", local, l.take)
		s.AddStandIn("gf checks", "https://gf-checks.invalid", func() []string {
			l.mu.Lock()
			defer l.mu.Unlock()
			defer func() { l.checks = nil }()
			return l.checks
		})
		s.mask.numbers[strconv.Itoa(port.n)] = "<ssh port>"
		s.variables["print"] = l.print
		add := func(id, name, from, folder string) {
			tnSQL(`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt")
				SELECT '`+id+`', '`+name+`', type, '{{gf}}`+folder+`', "insecureTLS", "apiTokenEnc", now() FROM "Connection" WHERE id = '`+from+`' RETURNING id, type)
				INSERT INTO provider_connections (connection_id) SELECT id FROM c WHERE type = 'pve'`)(t, s)
		}
		add("c-gf", "guests", "{{conn}}", "")
		add("c-gfb", "guest backups", "c-pbs", "/pbs")
		tnSQL(`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-gf', 'acme', 'c-gf', 'Guests', 'guests', 'lab')`,
			`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('vgf', 'v-gf', 'pve1')`,
			`INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('vsgf', 'v-gf', 'pbs-a'), ('vsgf2', 'v-gf', 'loose')`,
			`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('bgf', 'v-gf', 'c-gfb', 'main', 'tenant-a')`,
			`INSERT INTO vdc_pbs_pve_storages (id, vdc_pbs_namespace_id, pve_connection_id, pve_storage_name) VALUES ('pgf', 'bgf', 'c-gf', 'pbs-a')`,
			`INSERT INTO settings (key, tenant_id, value) VALUES ('guest_file_restore', 'default', '{"maxConcurrentJobs": 1, "spoolMinFreeBytes": 0}')`)(t, s)
		if change != nil {
			change(l)
		}
		s.gfSettle(t, l)
	}
}

// gfSettle keeps the database moving while a job works, so that the results of a
// step hold all of it.
func (s *Side) gfSettle(t testing.TB, l *gfLab) {
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() { stop(); <-done })
	go func() {
		defer close(done)
		moving := false
		for ctx.Err() == nil {
			time.Sleep(20 * time.Millisecond)
			l.mu.Lock()
			held := l.waiting > 0
			l.mu.Unlock()
			var busy bool
			if err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM guest_file_restore_jobs WHERE status = 'running' AND node <> 'gone' OR status = 'queued' AND created_at > now() AT TIME ZONE 'utc' - interval '1 second')`).Scan(&busy); err != nil {
				continue
			}
			if busy && !held {
				_, _ = s.DB.Exec(ctx, `INSERT INTO settings (key, tenant_id, value) VALUES ('harness-beat', 'default', to_jsonb(random())) ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`)
				moving = true
			} else if moving {
				_, _ = s.DB.Exec(ctx, `DELETE FROM settings WHERE key = 'harness-beat'`)
				moving = false
			}
		}
	}()
}

func (l *gfLab) log(call obj) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, encode(call))
}

// take returns the calls, in a fixed order, and the guest when it has changed.
func (l *gfLab) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	calls := l.calls
	l.calls = nil
	slices.Sort(calls)
	if now := encode(l.guest.show()); now != l.shown {
		if l.shown != "" || len(l.guest.nodes) > 1 {
			calls = append(calls, now)
		}
		l.shown = now
	}
	return calls
}

// ---- the files of the backup

type gfEntry struct {
	name, text, link string
	kind             byte
	mode             int64
	uid, gid         int
}

var (
	gfBig = strings.Repeat("0123456789abcdef", 6000) // more than one write of the agent
	// An empty file is not among them: it stops the whole Node server for good.
	gfTree = []gfEntry{
		{name: "etc", kind: tar.TypeDir, mode: 0o750, uid: 33, gid: 34},
		{name: "etc/a.conf", kind: tar.TypeReg, text: "alpha\n", mode: 0o640, uid: 1, gid: 42},
		{name: "etc/big.bin", kind: tar.TypeReg, text: gfBig, mode: 0o4755},
		{name: "etc/fifo", kind: tar.TypeFifo},
		{name: "etc/hard", kind: tar.TypeLink, link: "etc/a.conf"},
		{name: "etc/link", kind: tar.TypeSymlink, link: "a.conf", mode: 0o777, uid: 5, gid: 6},
		{name: "etc/sub", kind: tar.TypeDir, mode: 0o700},
		{name: "etc/sub/" + strings.Repeat("long-name-", 15), kind: tar.TypeReg, text: "deep\n", mode: 0o644},
		{name: "etc/sub/café.txt", kind: tar.TypeReg, text: "accent\n", mode: 0o644},
	}
	gfTime = time.Unix(1765670400, 0)
)

// gfArchive packs the files at a path of the backup, with their names from the
// last folder on.
func gfArchive(at string) (out []byte, found bool) {
	var packed bytes.Buffer
	z, _ := zstd.NewWriter(&packed)
	w := tar.NewWriter(z)
	for _, e := range gfTree {
		if e.name != at && !strings.HasPrefix(e.name, at+"/") {
			continue
		}
		found = true
		h := &tar.Header{Name: strings.TrimPrefix(e.name, strings.TrimPrefix(path.Dir(at)+"/", "./")), Typeflag: e.kind, Mode: e.mode, Uid: e.uid, Gid: e.gid, ModTime: gfTime, Linkname: e.link}
		if e.kind == tar.TypeReg {
			h.Size = int64(len(e.text))
		}
		_ = w.WriteHeader(h)
		_, _ = io.WriteString(w, e.text)
	}
	if at == "etc" {
		_ = w.WriteHeader(&tar.Header{Name: "etc/../../evil", Typeflag: tar.TypeReg, Size: 4, Mode: 0o644})
		_, _ = io.WriteString(w, "evil")
	}
	_ = w.Close()
	_ = z.Close()
	return packed.Bytes(), found
}

func gfList(at string) list {
	out := list{}
	for _, e := range gfTree {
		if path.Dir(e.name) != at {
			continue
		}
		kind := map[byte]string{tar.TypeDir: "d", tar.TypeReg: "f", tar.TypeSymlink: "l", tar.TypeFifo: "p", tar.TypeLink: "h"}[e.kind]
		item := obj{"text": path.Base(e.name), "type": kind, "leaf": kind != "d", "mtime": gfTime.Unix()}
		if kind == "f" {
			item["size"] = len(e.text)
		}
		out = append(out, item)
	}
	slices.Reverse(out)
	return out
}

// ---- the cluster and the Backup Server

func (l *gfLab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	at, isPBS := strings.CutPrefix(r.URL.Path, "/pbs")
	at = strings.TrimPrefix(at, "/api2/json")
	call := obj{"method": r.Method, "path": r.URL.EscapedPath(), "query": r.URL.Query(), "authorization": r.Header.Get("Authorization")}
	if host, _, _ := net.SplitHostPort(r.Host); host != "localhost" {
		call["host"] = host
	}
	file, _ := base64.StdEncoding.DecodeString(r.URL.Query().Get("filepath"))
	if len(file) > 0 {
		call["file"] = string(file)
	}
	var sent struct {
		Command []string `json:"command"`
		Input   *string  `json:"input-data"`
		File    string   `json:"file"`
		Content string   `json:"content"`
		Encode  *int     `json:"encode"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &sent); err != nil {
			call["body"] = string(body)
		}
	}
	reply := func(data any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(obj{"data": data})
	}
	refuse := func(status int, message string) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, message)
	}
	const vm = "/nodes/pve1/qemu/100"
	agent, _ := strings.CutPrefix(at, vm+"/agent/")
	switch agent {
	case "exec":
		command := sent.Command
		if command[0] == "powershell.exe" {
			command = append(slices.Clone(command[:len(command)-1]), gfPowerShell(command[len(command)-1]))
		}
		call["command"] = command
		if sent.Input != nil {
			call["input"] = *sent.Input
		}
	case "exec-status":
		call = nil // its number depends on the order of parallel calls
	case "file-write":
		content, _ := base64.StdEncoding.DecodeString(sent.Content)
		call["file"], call["bytes"], call["sum"], call["encode"] = sent.File, len(content), fmt.Sprintf("%x", sha256.Sum256(content))[:12], sent.Encode
	}
	if at == "/cluster/resources" && r.URL.Query().Get("type") == "vm" {
		l.mu.Lock()
		l.checks = append(l.checks, encode(call))
		l.mu.Unlock()
	} else if call != nil {
		l.log(call)
	}

	switch {
	case strings.HasSuffix(at, "/file-restore/download") || isPBS && strings.HasSuffix(at, "/pxar-file-download"):
		l.download(w, r, isPBS, string(file))
	case strings.HasSuffix(at, "/file-restore/list") || isPBS && strings.HasSuffix(at, "/catalog"):
		_, inner, _ := strings.Cut(strings.TrimPrefix(string(file), "/"), "/")
		if inner == "etc/locked" {
			refuse(500, "cannot list")
			return
		}
		reply(gfList(inner))
	case at == "/cluster/resources":
		all := list{obj{"type": "node", "node": "pve2", "status": "online"}, obj{"type": "node", "node": "pve1", "status": "online"},
			obj{"type": "storage", "storage": "pbs-a", "node": "pve1", "status": "available"}, obj{"type": "storage", "storage": "far", "node": "pve2", "status": "available"},
			obj{"type": "qemu", "vmid": 100, "node": "pve1", "pool": "lab", "name": "web"}, obj{"type": "qemu", "vmid": 101, "node": "pve1", "pool": "theirs"}, obj{"type": "lxc", "vmid": 200, "node": "pve1", "pool": "lab"}}
		if kind := r.URL.Query().Get("type"); kind != "" {
			all = ofType(all, kind)
		}
		reply(all)
	case at == vm+"/config":
		reply(obj{"name": "web", "ostype": "l26"})
	case at == "/nodes/pve1/lxc/200/config":
		reply(obj{"hostname": "ct"})
	case at == "/nodes/pve1/lxc/200/interfaces":
		reply(list{obj{"name": "lo", "inet": "127.0.0.1/8"}, obj{"name": "eth0", "inet": "192.168.7.9/24", "inet6": "fe80::1/64"}})
	case agent == "network-get-interfaces" && !l.noAgent:
		addresses := list{}
		for _, a := range l.hostsAre {
			addresses = append(addresses, obj{"ip-address": a, "prefix": 24})
		}
		reply(obj{"result": list{obj{"name": "lo", "ip-addresses": list{obj{"ip-address": "127.0.0.1"}, obj{"ip-address": "::1"}}}, obj{"name": "eth0", "ip-addresses": addresses}, obj{"name": "bare"}}})
	case l.noAgent && agent != "":
		refuse(500, `{"data":null,"message":"QEMU guest agent is not running\n"}`)
	case agent == "ping":
		reply(obj{"result": obj{}})
	case agent == "info":
		commands := list{}
		for _, name := range []string{"guest-exec", "guest-exec-status", "guest-file-open", "guest-file-write", "guest-file-close", "guest-get-osinfo"} {
			commands = append(commands, obj{"name": name, "enabled": !l.blocked || name != "guest-exec"})
		}
		reply(obj{"result": obj{"version": "9.2", "supported_commands": commands}})
	case agent == "get-osinfo" && l.windows:
		reply(obj{"result": obj{"id": "mswindows", "pretty-name": "Windows Server 2025"}})
	case agent == "get-osinfo":
		reply(obj{"result": obj{"id": "debian", "name": "Debian GNU/Linux", "pretty-name": "Debian 13", "kernel-release": "6.12"}})
	case agent == "file-write":
		content, _ := base64.StdEncoding.DecodeString(sent.Content)
		l.guest.put(sent.File, gfNode{data: content, mode: 0o644})
		reply(nil)
	case agent == "exec":
		l.mu.Lock()
		l.outputs = append(l.outputs, l.run(sent.Command, sent.Input))
		pid := len(l.outputs)
		l.mu.Unlock()
		reply(obj{"pid": pid})
	case agent == "exec-status":
		pid, _ := strconv.Atoi(r.URL.Query().Get("pid"))
		l.mu.Lock()
		o := l.outputs[pid-1]
		l.mu.Unlock()
		reply(obj{"exited": 1, "exitcode": o.Code, "out-data": o.Out, "err-data": o.Err})
	default:
		refuse(501, `{"data":null}`)
	}
}

func (l *gfLab) download(w http.ResponseWriter, r *http.Request, isPBS bool, file string) {
	_, inner, _ := strings.Cut(strings.TrimPrefix(file, "/"), "/")
	if strings.HasPrefix(file, "/drive-") { // a partition of a disk
		inner = strings.Join(strings.Split(file, "/")[4:], "/")
	}
	switch path.Base(inner) {
	case "slow":
		l.mu.Lock()
		gate := l.open
		l.waiting++
		l.mu.Unlock()
		defer func() { l.mu.Lock(); l.waiting--; l.mu.Unlock() }()
		select {
		case <-gate:
		case <-r.Context().Done():
		}
		inner = "etc/a.conf"
	case "refused":
		w.WriteHeader(500)
		_, _ = io.WriteString(w, `{"data":null,"message":"no such file"}`)
		return
	case "plain":
		w.WriteHeader(502)
		_, _ = io.WriteString(w, " bad gateway ")
		return
	case "damaged":
		_, _ = io.WriteString(w, "this is no archive")
		return
	}
	if isPBS && r.URL.Query().Get("tar") == "" { // a file comes as it is
		for _, e := range gfTree {
			if e.name == inner {
				_, _ = io.WriteString(w, e.text)
				return
			}
		}
	}
	packed, found := gfArchive(inner)
	switch {
	case !found:
		w.WriteHeader(404)
		_, _ = io.WriteString(w, `{"errors":{"filepath":"not in the archive"}}`)
	default:
		_, _ = w.Write(packed)
	}
}

// ---- the guest agent

func gfPowerShell(encoded string) string {
	raw, _ := base64.StdEncoding.DecodeString(encoded)
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	return string(utf16.Decode(units))
}

// run does what a script of the agent would do in the guest.
func (l *gfLab) run(command []string, input *string) gfOutput {
	g := l.guest
	if command[0] == "powershell.exe" {
		script := gfPowerShell(command[len(command)-1])
		var in struct {
			Path, Target, Staged string
			Parts                []string
		}
		if input != nil {
			_ = json.Unmarshal([]byte(*input), &in)
		}
		switch {
		case strings.Contains(script, "GetHostName"):
			return gfOutput{Out: "WIN\r\n"}
		case strings.Contains(script, "NewGuid"):
			return gfOutput{Out: gfWinDir + "\r\n"}
		case strings.Contains(script, "Test-Path"):
			if g.at(in.Path) == nil {
				return gfOutput{Code: 1}
			}
		case strings.Contains(script, "-ItemType Directory"):
			g.put(in.Path, gfNode{kind: 'd'})
		case strings.Contains(script, "CopyTo"):
			g.join(in.Target, in.Parts)
		case strings.Contains(script, "Move-Item"):
			g.move(in.Staged, in.Target)
		case strings.Contains(script, "-Recurse"):
			g.removeAll(in.Path)
		}
		return gfOutput{}
	}
	if len(command) < 4 || command[0] != "sh" {
		return gfOutput{Code: 127}
	}
	script, args := command[2], append(slices.Clone(command[4:]), "", "", "", "", "")
	n := g.at(args[0])
	switch {
	case strings.HasPrefix(script, "hostname"):
		return gfOutput{Out: "web\n"}
	case strings.Contains(script, "getent passwd"):
		return gfOutput{Out: "/root"}
	case strings.Contains(script, "mktemp -d"):
		g.put(gfStage, gfNode{kind: 'd', mode: 0o700})
		return gfOutput{Out: gfStage + "\n"}
	case strings.HasPrefix(script, `test -e`):
		if n == nil {
			return gfOutput{Code: 1}
		}
	case strings.Contains(script, `mkdir -p -- "$1"`):
		return g.mkdirs(args[0])
	case strings.Contains(script, `cat -- "$@"`):
		g.join(args[0], command[5:])
	case strings.Contains(script, "mv -fT"):
		if to := g.at(args[1]); to != nil && to.kind == 'd' {
			return gfOutput{Code: 5, Err: args[1] + " is a directory\n"}
		}
		g.meta(args[0], args[2], args[3], args[4])
		g.move(args[0], args[1])
	case strings.HasPrefix(script, "stat -c %u:%g"):
		if n == nil {
			return gfOutput{Code: 1}
		}
		return gfOutput{Out: fmt.Sprintf("%d:%d\n", n.uid, n.gid)}
	case strings.Contains(script, "ln -sfn"):
		g.put(args[0], gfNode{kind: 'l', link: args[1]})
		g.meta(args[0], "", args[2], "")
	case strings.Contains(script, "rm -rf"):
		g.removeAll(args[0])
	case strings.Contains(script, `chmod "$2"`):
		g.meta(args[0], args[1], args[2], args[3])
	default:
		return gfOutput{Code: 127, Err: "unknown script"}
	}
	return gfOutput{}
}

// ---- the files of the guest

type gfNode struct {
	kind     byte // 'd', 'l' or 0 for a file
	mode     uint32
	uid, gid int
	time     int64
	data     []byte
	link     string
}

type gfFiles struct {
	mu    sync.Mutex
	nodes map[string]*gfNode
}

func newGfFiles() *gfFiles {
	return &gfFiles{nodes: map[string]*gfNode{"/": {kind: 'd', mode: 0o755}}}
}

func (g *gfFiles) at(name string) *gfNode {
	g.mu.Lock()
	defer g.mu.Unlock()
	if n := g.nodes[name]; n != nil {
		c := *n
		return &c
	}
	return nil
}

func (g *gfFiles) put(name string, n gfNode) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if old := g.nodes[name]; old != nil && old.kind == 'd' && n.kind == 'd' {
		return
	}
	g.nodes[name] = &n
}

// mkdirs makes a folder and those above it. A link of another user stops it.
func (g *gfFiles) mkdirs(name string) gfOutput {
	at := ""
	for _, part := range strings.Split(strings.Trim(name, "/"), "/") {
		if at += "/" + part; g.at(at) == nil {
			g.put(at, gfNode{kind: 'd', mode: 0o755})
		} else if n := g.at(at); n.kind == 'l' && n.uid != 0 {
			return gfOutput{Code: 3, Err: fmt.Sprintf("%s is a symlink owned by uid %d\n", at, n.uid)}
		} else if n.kind == 0 {
			return gfOutput{Code: 1, Err: "mkdir: not a directory\n"}
		}
	}
	return gfOutput{}
}

func (g *gfFiles) join(target string, parts []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.nodes[target] == nil {
		g.nodes[target] = &gfNode{mode: 0o644}
	}
	for _, p := range parts {
		if n := g.nodes[p]; n != nil {
			g.nodes[target].data = append(g.nodes[target].data, n.data...)
			delete(g.nodes, p)
		}
	}
}

func (g *gfFiles) meta(name, mode, owner, at string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := g.nodes[name]
	if n == nil {
		return
	}
	if m, err := strconv.ParseUint(mode, 8, 32); err == nil {
		n.mode = uint32(m)
	}
	_, _ = fmt.Sscanf(owner, "%d:%d", &n.uid, &n.gid)
	if t, err := strconv.ParseInt(at, 10, 64); err == nil {
		n.time = t
	}
}

func (g *gfFiles) move(from, to string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.nodes[from] == nil {
		return false
	}
	g.nodes[to] = g.nodes[from]
	delete(g.nodes, from)
	return true
}

func (g *gfFiles) removeAll(name string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	maps.DeleteFunc(g.nodes, func(at string, _ *gfNode) bool {
		return at == name || strings.HasPrefix(at, name+"/") || strings.HasPrefix(at, name+`\`)
	})
}

func (g *gfFiles) show() obj {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := obj{}
	for name, n := range g.nodes {
		text := fmt.Sprintf("%s %o %d:%d at %d", map[byte]string{'d': "folder", 'l': "link", 0: "file"}[n.kind], n.mode, n.uid, n.gid, n.time)
		switch {
		case n.kind == 'l':
			text += " to " + n.link
		case len(n.data) > 100:
			text += fmt.Sprintf(" with %d bytes, %x", len(n.data), sha256.Sum256(n.data))[:40]
		case n.kind == 0:
			text += fmt.Sprintf(" with %q", n.data)
		}
		out[gfTemporary.ReplaceAllString(name, ".pxc-<random>")] = text
	}
	return obj{"guest": out}
}

var gfTemporary = regexp.MustCompile(`\.pxc-[0-9a-f]{16}`)

// ---- the SSH server of the guest

// listen starts the SSH server. The user decides what is behind it: "root" and
// "alice" are on Linux, "win" on Windows, "bsd" on something else, "nosftp" may
// not move files, and "typing" is asked for the password.
func (l *gfLab) listen() {
	seed := sha256.Sum256([]byte("guest host key"))
	signer, _ := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	l.print = ssh.FingerprintSHA256(signer.PublicKey())
	user := sha256.Sum256([]byte("guest user key"))
	known, _ := ssh.NewPublicKey(ed25519.NewKeyFromSeed(user[:]).Public())
	config := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_9.9",
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if string(p) != gfPass || c.User() == "typing" || c.User() == "keys" {
				return nil, errors.New("no")
			}
			return nil, nil
		},
		KeyboardInteractiveCallback: func(c ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			said, err := ask("", "", []string{"Password: "}, []bool{false})
			if err != nil || len(said) != 1 || said[0] != gfPass || c.User() != "typing" {
				return nil, errors.New("no")
			}
			return nil, nil
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() != "keys" || !bytes.Equal(key.Marshal(), known.Marshal()) {
				return nil, errors.New("no")
			}
			return nil, nil
		},
	}
	config.AddHostKey(signer)
	at, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = at.Close() })
	l.port.n = at.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			conn, err := at.Accept()
			if err != nil {
				return
			}
			go l.serve(conn, config)
		}
	}()
}

func (l *gfLab) serve(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()
	client, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for c := range channels {
		channel, requests, err := c.Accept()
		if err != nil {
			return
		}
		go func() {
			defer channel.Close()
			for r := range requests {
				var what struct{ Text string }
				_ = ssh.Unmarshal(r.Payload, &what)
				if r.Type == "subsystem" && what.Text == "sftp" && client.User() != "nosftp" {
					_ = r.Reply(true, nil)
					go ssh.DiscardRequests(requests)
					h := gfSFTP{l.guest, client.User()}
					_ = sftp.NewRequestServer(channel, sftp.Handlers{FileGet: h, FilePut: h, FileCmd: h, FileList: h}).Serve()
					return
				}
				if r.Type != "exec" {
					_ = r.Reply(false, nil)
					continue
				}
				_ = r.Reply(true, nil)
				l.log(obj{"ssh": what.Text, "user": client.User()})
				out, code := "", uint32(127)
				windows, linux := client.User() == "win", client.User() != "win" && client.User() != "bsd"
				switch {
				case what.Text == "uname -s" && linux:
					out, code = "Linux\n", 0
				case what.Text == "cmd /c ver" && windows:
					out, code = "\r\nMicrosoft Windows [Version 10.0.26100.1]\r\n", 0
				case what.Text == "id -u" && linux:
					out, code = map[bool]string{true: "0\n", false: "1000\n"}[client.User() == "root"], 0
				case what.Text == "hostname":
					out, code = "guest\n", 0
				}
				_, _ = io.WriteString(channel, out)
				_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
				return
			}
		}()
	}
}

// gfSFTP serves the files of the guest over SFTP.
type gfSFTP struct {
	files *gfFiles
	user  string
}

type gfInfo struct {
	name string
	gfNode
}

func (i gfInfo) Name() string       { return i.name }
func (i gfInfo) Size() int64        { return int64(len(i.data)) }
func (i gfInfo) ModTime() time.Time { return time.Unix(i.time, 0) }
func (i gfInfo) IsDir() bool        { return i.kind == 'd' }
func (i gfInfo) Sys() any           { return nil }
func (i gfInfo) Uid() uint32        { return uint32(i.uid) }
func (i gfInfo) Gid() uint32        { return uint32(i.gid) }
func (i gfInfo) Mode() os.FileMode {
	return os.FileMode(i.mode&0o777) | map[byte]os.FileMode{'d': os.ModeDir, 'l': os.ModeSymlink}[i.kind]
}

type gfInfos []os.FileInfo

func (l gfInfos) ListAt(out []os.FileInfo, at int64) (int, error) {
	if at >= int64(len(l)) {
		return 0, io.EOF
	}
	return copy(out, l[at:]), nil
}

func (h gfSFTP) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	n := h.files.at(r.Filepath)
	if n == nil {
		return nil, os.ErrNotExist
	}
	return gfInfos{gfInfo{path.Base(r.Filepath), *n}}, nil
}

func (h gfSFTP) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	if n := h.files.at(r.Filepath); n != nil && n.kind == 'l' {
		r.Filepath = path.Join(path.Dir(r.Filepath), n.link)
	}
	return h.Lstat(r)
}

func (h gfSFTP) RealPath(string) (string, error) {
	return cmp.Or(map[string]string{"root": "/root"}[h.user], "/home/"+h.user), nil
}

func (h gfSFTP) Fileread(*sftp.Request) (io.ReaderAt, error) { return nil, os.ErrPermission }

func (h gfSFTP) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	if h.files.at(r.Filepath) != nil && r.Pflags().Excl {
		return nil, sftp.ErrSSHFxFailure
	}
	if h.files.at(path.Dir(r.Filepath)) == nil {
		return nil, os.ErrPermission
	}
	h.files.put(r.Filepath, gfNode{mode: 0o600})
	return gfWriter{h.files, r.Filepath}, nil
}

type gfWriter struct {
	files *gfFiles
	name  string
}

func (w gfWriter) WriteAt(p []byte, at int64) (int, error) {
	w.files.mu.Lock()
	defer w.files.mu.Unlock()
	n := w.files.nodes[w.name]
	if need := int(at) + len(p); need > len(n.data) {
		n.data = append(n.data, make([]byte, need-len(n.data))...)
	}
	return copy(n.data[at:], p), nil
}

func (h gfSFTP) Filecmd(r *sftp.Request) error {
	switch r.Method {
	case "Setstat":
		a, f := r.Attributes(), r.AttrFlags()
		if f.UidGid && h.user != "root" {
			return os.ErrPermission
		}
		mode, owner, at := "", "", ""
		if f.Permissions {
			mode = strconv.FormatUint(uint64(a.Mode&0o7777), 8)
		}
		if f.UidGid {
			owner = fmt.Sprintf("%d:%d", a.UID, a.GID)
		}
		if f.Acmodtime {
			at = strconv.Itoa(int(a.Mtime))
		}
		h.files.meta(r.Filepath, mode, owner, at)
	case "Rename":
		if h.files.at(r.Target) != nil {
			return sftp.ErrSSHFxFailure
		}
		return h.PosixRename(r)
	case "Mkdir":
		h.files.put(r.Filepath, gfNode{kind: 'd', mode: 0o755})
	case "Symlink":
		h.files.put(r.Target, gfNode{kind: 'l', mode: 0o777, link: r.Filepath})
	case "Remove":
		if h.files.at(r.Filepath) == nil {
			return os.ErrNotExist
		}
		h.files.removeAll(r.Filepath)
	default:
		return sftp.ErrSSHFxOpUnsupported
	}
	return nil
}

func (h gfSFTP) PosixRename(r *sftp.Request) error {
	if !h.files.move(r.Filepath, r.Target) {
		return os.ErrNotExist
	}
	return nil
}

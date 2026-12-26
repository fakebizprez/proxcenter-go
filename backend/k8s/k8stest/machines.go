package k8stest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// K3sVersions are what the stand-in for the releases of k3s has, the newest last.
var K3sVersions = []string{"v1.36.7+k3s1", "v1.37.4+k3s1", "v1.38.1+k3s1"}

// Releases answers for the places that k3s is released at.
type Releases struct{}

func (Releases) RoundTrip(r *http.Request) (*http.Response, error) {
	body, status := "", http.StatusNotFound
	switch {
	case r.URL.Host == "update.k3s.io":
		body, status = `{"data":[{"name":"stable","latest":"v1.37.4+k3s1"},{"name":"latest","latest":"v1.38.1+k3s1"},{"name":"v1.36","latest":"v1.36.7+k3s1"},{"name":"testing","latest":"v1.39.0-rc1+k3s1"}]}`, http.StatusOK
	case r.URL.Host == "github.com" && strings.HasSuffix(r.URL.Path, "/sha256sum-amd64.txt"):
		if version := strings.Split(r.URL.Path, "/")[5]; slices.Contains(K3sVersions, version) {
			body, status = strings.Repeat("0", 64)+"  k3s-airgap-images-amd64.tar\n"+K3sSum(version)+"  k3s\n", http.StatusOK
		}
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// K3sSum is the checksum of a version there.
func K3sSum(version string) string {
	digits := regexp.MustCompile(`[^0-9]`).ReplaceAllString(version, "")
	return strings.Repeat("a", 64-len(digits)) + digits
}

// Machine is what runs on a machine of the stand-in.
type Machine struct {
	Name, Address, Version string
	Files                  map[string]string
	Running                bool // k3s

	port     int
	listener net.Listener
	print    string // of its host key
}

// Machines play what runs on the machines of a PVE: SSH, and as much of k3s as
// brings nodes into the cluster Kube. They play its nodes over SSH too.
type Machines struct {
	PVE  *PVE
	Kube *Server
	// Impostor is an address whose machine shows a key of its own, not the one it
	// was given.
	Impostor string

	mu      sync.Mutex
	up      map[string]*Machine // by address
	snippet map[string]string   // files on the nodes, by path
	fail    map[string]string   // what a script says instead of working, by its name, or name and machine
	heard   []string            // each script with its machine and arguments
	inputs  []string
	texts   []string // the whole commands
}

// NewMachines starts to play.
func NewMachines(p *PVE, kube *Server) *Machines {
	m := &Machines{PVE: p, Kube: kube, up: map[string]*Machine{}, snippet: map[string]string{}, fail: map[string]string{}}
	p.Machine = m.changed
	return m
}

// Nodes gives the nodes of the PVE an SSH server each, and lets a connection sign
// in there.
func (m *Machines) Nodes(t *testing.T, k *api.Kit, connection string) {
	t.Helper()
	NodeShells(t, k, connection, m.PVE.Nodes, m.onNode)
}

// NodeShells gives nodes an SSH server each, lets a connection sign in there, and lets
// answer play the commands.
func NodeShells(t *testing.T, k *api.Kit, connection string, nodes []string, answer func(node, line, input string) (out, problem string, code uint32)) {
	t.Helper()
	password, err := k.Keys.Encrypt("pw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `UPDATE "Connection" SET "sshEnabled" = true, "sshPassEnc" = $2, "sshAuthMethod" = 'password' WHERE id = $1`, connection, password); err != nil {
		t.Fatal(err)
	}
	for _, node := range nodes {
		signer := newSigner(t)
		config := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
		config.AddHostKey(signer)
		l := listen(t)
		go serve(l, config, func(line, input string) (string, string, uint32) { return answer(node, line, input) })
		port := l.Addr().(*net.TCPAddr).Port
		if _, err := k.DB.Exec(t.Context(), `INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "sshPort", enabled, "updatedAt") VALUES ($1::text || $2::text, $1, $2, '127.0.0.1', $3, true, now())`, connection, node, port); err != nil {
			t.Fatal(err)
		}
		if _, err := k.SSH.Keys.Verify(t.Context(), "127.0.0.1", port, signer.PublicKey().Marshal()); err != nil {
			t.Fatal(err)
		}
		if ok, err := k.SSH.Keys.Confirm(t.Context(), "127.0.0.1:"+strconv.Itoa(port), ssh.FingerprintSHA256(signer.PublicKey()), "test"); err != nil || !ok {
			t.Fatalf("the key of %s: %v %v", node, ok, err)
		}
	}
}

func newSigner(t *testing.T) ssh.Signer {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err == nil {
		var s ssh.Signer
		if s, err = ssh.NewSignerFromKey(key); err == nil {
			return s
		}
	}
	if t != nil {
		t.Fatal(err)
	}
	panic(err)
}

func listen(t *testing.T) net.Listener {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		if t != nil {
			t.Fatal(err)
		}
		panic(err)
	}
	if t != nil {
		t.Cleanup(func() { _ = l.Close() })
	}
	return l
}

func serve(l net.Listener, config *ssh.ServerConfig, answer func(line, input string) (out, problem string, code uint32)) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			_, channels, requests, err := ssh.NewServerConn(conn, config)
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
					for r := range requests {
						if r.Type != "exec" {
							_ = r.Reply(r.Type == "env", nil)
							continue
						}
						_ = r.Reply(true, nil)
						input, _ := io.ReadAll(channel)
						out, problem, code := answer(string(r.Payload[4:]), string(input))
						_, _ = io.WriteString(channel, out)
						_, _ = io.WriteString(channel.Stderr(), problem)
						_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
						_ = channel.Close()
					}
				}()
			}
		}()
	}
}

// words splits a command of quoted words as a shell does.
func words(line string) (out []string) {
	word, in, any := "", false, false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '\'':
			in, any = !in, true
		case !in && c == '\\' && i+1 < len(line):
			i++
			word, any = word+string(line[i]), true
		case !in && c == ' ':
			if any {
				out = append(out, word)
			}
			word, any = "", false
		default:
			word, any = word+string(c), true
		}
	}
	if any {
		out = append(out, word)
	}
	return out
}

func (m *Machines) onNode(node, line, input string) (string, string, uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.texts, m.inputs = append(m.texts, line), append(m.inputs, input)
	switch w := words(line); {
	case strings.Contains(line, "hostname"):
		return node + "\n", "", 0
	case len(w) == 5 && w[3] == "pxc-snippet":
		if why := m.fail["pxc-snippet"]; why != "" {
			return "", why, 1
		}
		m.snippet[node+":"+w[4]] = input
	case len(w) == 3 && w[0] == "rm":
		delete(m.snippet, node+":"+w[2])
	default:
		return "", "the test does not know this command", 127
	}
	return "", "", 0
}

// changed hears what happens to the machines in Proxmox.
func (m *Machines) changed(what string, vmid int, vm VM) {
	m.mu.Lock()
	defer m.mu.Unlock()
	at := ""
	for part := range strings.SplitSeq(vm.Config["ipconfig0"], ",") {
		if a, ok := strings.CutPrefix(part, "ip="); ok {
			at, _, _ = strings.Cut(a, "/")
		}
	}
	old := m.up[at]
	switch {
	case at == "" || what == "made":
	case what == "stop" || what == "destroyed":
		if old != nil {
			_ = old.listener.Close()
			old.Running, old.port = false, 0
			if what == "destroyed" {
				delete(m.up, at)
			}
		}
	case what == "start":
		keys, _ := url.QueryUnescape(vm.Config["sshkeys"])
		signer := newSigner(nil)
		if file, ok := strings.CutPrefix(vm.Config["cicustom"], "vendor=local:snippets/"); ok {
			if own := hostKey(m.snippet[vm.Node+":/var/lib/vz/snippets/"+file]); own != nil && at != m.Impostor {
				signer = own
			}
		}
		one := &Machine{Name: vm.Config["name"], Address: at, Files: map[string]string{}, print: ssh.FingerprintSHA256(signer.PublicKey())}
		config := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			for line := range strings.Lines(keys) {
				if allowed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err == nil && string(allowed.Marshal()) == string(key.Marshal()) && c.User() == vm.Config["ciuser"] {
					return nil, nil
				}
			}
			return nil, fmt.Errorf("no")
		}}
		config.AddHostKey(signer)
		one.listener = listen(nil)
		one.port = one.listener.Addr().(*net.TCPAddr).Port
		m.up[at] = one
		go serve(one.listener, config, func(line, input string) (string, string, uint32) { return m.onMachine(one, line, input) })
	}
}

// hostKey reads the host key in the file of a first start.
func hostKey(file string) ssh.Signer {
	_, rest, ok := strings.Cut(file, "ed25519_private: |\n")
	key, _, ok2 := strings.Cut(rest, "  ed25519_public:")
	if !ok || !ok2 {
		return nil
	}
	s, err := ssh.ParsePrivateKey([]byte(strings.ReplaceAll(key, "    ", "")))
	if err != nil {
		return nil
	}
	return s
}

// Close ends the machines.
func (m *Machines) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, one := range m.up {
		_ = one.listener.Close()
	}
}

// At is where the SSH server of an address really is. Nothing answers where there
// is no machine.
func (m *Machines) At(address string) (string, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if one := m.up[address]; one != nil && one.port != 0 {
		return "127.0.0.1", one.port
	}
	return "127.0.0.1", 1
}

// MachineAt reports whether a machine has an address.
func (m *Machines) MachineAt(address string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.up[address] != nil
}

// Machine returns a copy of a machine by its name, or nil.
func (m *Machines) Machine(name string) *Machine {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, one := range m.up {
		if one.Name == name {
			c := *one
			return &c
		}
	}
	return nil
}

// Fail makes a script, such as "pxc-fetch" or "pxc-fetch one-cp-1", fail with some
// words. No words let it work again.
func (m *Machines) Fail(script, words string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail[script] = words
}

// Heard returns the scripts that ran, each as "machine script arguments".
func (m *Machines) Heard() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.heard)
}

// Commands returns every command whole, and Inputs what they got as input.
func (m *Machines) Commands() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.texts, "\n")
}

// Inputs returns what the commands got as input.
func (m *Machines) Inputs() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.inputs, "\n")
}

// Snippets returns the files that are on the nodes.
func (m *Machines) Snippets() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.snippet) }

func (m *Machines) onMachine(o *Machine, line, input string) (out, problem string, code uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.texts, m.inputs = append(m.texts, line), append(m.inputs, input)
	w := words(line)
	if len(w) < 6 || strings.Join(w[:4], " ") != "sudo -n sh -c" {
		return "", "the test does not know this command: " + line, 127
	}
	name, args := w[5], w[6:]
	m.heard = append(m.heard, strings.TrimSpace(o.Name+" "+name+" "+strings.Join(args, " ")))
	for _, key := range []string{name, name + " " + o.Name} {
		if why := m.fail[key]; why != "" {
			return "", why, 1
		}
	}
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch name {
	case "pxc-settle":
		return o.Name + "\n", "", 0
	case "pxc-fetch":
		version, _ := url.PathUnescape(strings.Split(arg(0), "/")[7])
		if arg(1) != K3sSum(version) {
			return "", "the download does not have the checksum of the release", 1
		}
		o.Files["version"] = version
		return "installed\n", "", 0
	case "pxc-write":
		o.Files[arg(0)] = input
	case "pxc-drop":
		for _, f := range args {
			delete(o.Files, f)
		}
	case "pxc-start", "pxc-restart":
		if name == "pxc-start" {
			o.Files["/etc/systemd/system/"+arg(0)+".service"] = input
		}
		o.Running, o.Version = true, o.Files["version"]
		m.Kube.node(o)
	case "pxc-stop", "pxc-forget":
		o.Running = false
	case "pxc-reset":
		o.Files["reset"] = input
		return "Managed etcd cluster membership has been reset, restart without --cluster-reset flag now.\n", "", 0
	case "pxc-running":
		if !o.Running {
			return "", "inactive", 3
		}
		return "ok", "", 0
	case "pxc-logs":
		return "k3s says something\n", "", 0
	case "pxc-token":
		var c struct{ Token string }
		_ = json.Unmarshal([]byte(o.Files["/etc/rancher/k3s/config.yaml"]), &c)
		if !strings.HasPrefix(c.Token, "K10") {
			c.Token = "K10" + strings.Repeat("c", 64) + "::server:" + c.Token
		}
		return c.Token + "\n", "", 0
	case "pxc-ca":
		return m.Kube.CA(), "", 0
	case "pxc-snapshot":
		return "time=now level=info\nSnapshot " + arg(0) + "-" + o.Name + "-1 saved.\n", "", 0
	case "pxc-unsnapshot":
		return "Snapshot " + arg(0) + " deleted.\n", "", 0
	case "pxc-kubectl":
		switch all := strings.Join(args, " "); {
		case !o.Running:
			return "", "connection refused", 1
		case strings.HasPrefix(all, "get node "):
			n := m.Kube.Object("/api/v1/nodes/" + arg(2))
			if n == "" {
				return "", "not found", 1
			}
			return n, "", 0
		case strings.Contains(all, "jsonpath={.data.token}"):
			return base64.StdEncoding.EncodeToString([]byte(Token)), "", 0
		case strings.HasPrefix(all, "apply "), strings.Contains(all, "delete "):
			return "done\n", "", 0
		}
		return "", "the test does not know this command: " + line, 127
	default:
		return "", "the test does not know this script: " + name, 127
	}
	return "", "", 0
}

// node makes a machine a node of the cluster, or gives it a new version.
func (s *Server) node(o *Machine) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := "/api/v1/nodes/" + o.Name
	n := s.objects[at]
	if n == nil {
		n = object{"apiVersion": "v1", "kind": "Node", "metadata": object{}, "spec": object{}}
	}
	args := []string{"agent"}
	if _, isServer := o.Files["/etc/systemd/system/k3s.service"]; isServer {
		var c struct{ Disable []string }
		_ = json.Unmarshal([]byte(o.Files["/etc/rancher/k3s/config.yaml"]), &c)
		args = []string{"server"}
		for _, part := range c.Disable {
			args = append(args, "--disable", part)
		}
	}
	raw, _ := json.Marshal(args)
	about, _ := n["metadata"].(object)
	about["annotations"] = object{"k3s.io/node-args": string(raw)}
	n["status"] = object{"conditions": []any{object{"type": "Ready", "status": "True"}}, "nodeInfo": object{"kubeletVersion": o.Version}, "addresses": []any{object{"type": "InternalIP", "address": o.Address}}}
	s.keep(at, n)
}

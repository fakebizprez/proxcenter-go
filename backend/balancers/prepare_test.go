package balancers

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/cloudimage"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// snippets are the files on the nodes, by node and path.
type snippets struct {
	mu    sync.Mutex
	files map[string]string
	lines []string
}

func (n *snippets) all() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := []string{}
	for name := range n.files {
		out = append(out, name)
	}
	return out
}

// prepares is a stage where templates can be made. A machine brings its packages when its
// file of the first start asks for them.
func (s *stage) prepares() *snippets {
	s.Helper()
	s.provides()
	n := &snippets{files: map[string]string{}}
	if err := s.Keys.Refresh(s.Context()); err != nil {
		s.Fatal(err)
	}
	k8stest.NodeShells(s.T, s.Kit, "c1", []string{"pve1", "pve2"}, func(node, line, input string) (string, string, uint32) {
		n.mu.Lock()
		defer n.mu.Unlock()
		if strings.Contains(line, "hostname") {
			return node + "\n", "", 0
		}
		n.lines = append(n.lines, line)
		file := line[strings.LastIndex(line, "'/")+1 : len(line)-1]
		switch {
		case strings.HasPrefix(line, "sh -c 'umask 077; cat > \"$1\"' pxc-snippet '"):
			n.files[node+":"+file] = input
		case strings.HasPrefix(line, "rm -f '"):
			delete(n.files, node+":"+file)
		default:
			return "", "what?", 127
		}
		return "", "", 0
	})
	s.lab.Fresh = func(vmid int, config map[string]any) *lab.Inside {
		n.mu.Lock()
		defer n.mu.Unlock()
		name, _ := strings.CutPrefix(fmt.Sprint(config["cicustom"]), "vendor=local:snippets/")
		file := n.files["pve1:/var/lib/vz/snippets/"+name] + n.files["pve2:/var/lib/vz/snippets/"+name]
		if !strings.HasPrefix(file, "#cloud-config\n") || !strings.Contains(file, "  - qemu-guest-agent\n") {
			return nil
		}
		in := &lab.Inside{}
		for _, p := range []string{"haproxy", "keepalived", "socat"} {
			if !strings.Contains(file, "  - "+p+"\n") {
				in.Missing = append(in.Missing, p)
			}
		}
		return in
	}
	s.want(200, "root", "PUT", platforms+"/c1", settings())
	s.lab.Changes()
	return n
}

// prepare starts the run and waits for its end. It returns its status and its log.
func (s *stage) prepare(user string) (status, log string) {
	s.Helper()
	s.want(202, user, "POST", platforms+"/c1/prepare", nil)
	return s.work()
}

func (s *stage) work() (status, log string) {
	s.Helper()
	k8sruns.Of(s.Kit).Wait()
	r := s.want(200, "root", "GET", platforms+"/c1/prepare", nil)
	raw, err := json.Marshal(r.body)
	if err != nil {
		s.Fatal(err)
	}
	var v k8sruns.View
	if err := json.Unmarshal(raw, &v); err != nil {
		s.Fatal(err)
	}
	for _, l := range v.Lines {
		log += l.Level + ": " + l.Text + "\n"
	}
	return v.Status, log
}

func (s *stage) templates() []string {
	s.Helper()
	return s.names(`SELECT node || ' ' || vmid || ' ' || CASE WHEN ours THEN 'ours' ELSE 'theirs' END || ' ' || state FROM balancer_templates`)
}

func TestPrepare(t *testing.T) {
	s := newStage(t)
	files := s.prepares()
	s.lab.Put(9000, lab.Guest{Kind: "qemu", Config: object{"name": "somebody else"}})

	// Who may.
	s.role("changes", "admin.settings.view", "admin.settings.vdcs")
	s.role("makes", "admin.settings.view", "admin.settings.vdcs", "vm.create", "vm.delete", "connection.view")
	s.user("carl", "default", "changes", "global", "")
	s.user("mara", "default", "makes", "global", "")
	for user, status := range map[string]int{"": 401, "ann": 403, "bob": 403, "carl": 403} {
		if got := s.ask(user, "POST", platforms+"/c1/prepare", nil).Code; got != status {
			t.Errorf("%q makes a template: %d", user, got)
		}
	}
	for user, status := range map[string]int{"": 401, "ann": 403, "bob": 403} {
		if got := s.ask(user, "GET", platforms+"/c1/prepare", nil).Code; got != status {
			t.Errorf("%q reads the log: %d", user, got)
		}
	}
	if got := s.ask("root", "GET", platforms+"/c1/prepare", nil).Code; got != 404 {
		t.Errorf("the log of nothing: %d", got)
	}

	status, log := s.prepare("mara")
	if status != "done" {
		t.Fatalf("%s\n%s", status, log)
	}
	if !slices.ContainsFunc(s.lab.Changes(), func(call string) bool {
		return strings.Contains(call, "/download-url ") && strings.Contains(call, "checksum="+cloudimage.Sum) && strings.Contains(call, "checksum-algorithm=sha256")
	}) {
		t.Error("the image was downloaded without its checksum")
	}
	if got := s.templates(); !slices.Equal(got, []string{"pve1 9001 ours ready", "pve2 9002 ours ready"}) {
		t.Errorf("the templates: %q", got)
	}
	if got := s.list("root")[0]; got["ready"] != true || got["templates"].([]any)[0].(object)["versions"].(object)["haproxy"] != "2.8.30-0ubuntu0.24.04.2" {
		t.Errorf("the cluster: %v", got)
	}
	g := s.lab.Guest(9001)
	for key, want := range map[string]string{"template": "1", "agent": "enabled=1", "ciupgrade": "0", "onboot": "0"} {
		if got := fmt.Sprint(g.Config[key]); got != want {
			t.Errorf("%s of the template is %s", key, got)
		}
	}
	for _, key := range []string{"net0", "ipconfig0", "cicustom", "nameserver", "sshkeys", "ciuser", "cipassword"} {
		if v, there := g.Config[key]; there {
			t.Errorf("the template still has %s=%v", key, v)
		}
	}
	if !g.Inside.Sealed || g.Pool != "pxc-balancers" || g.Status != "stopped" || !strings.HasPrefix(fmt.Sprint(g.Config["description"]), "proxcenter-balancer-template plan=") {
		t.Errorf("the template: %+v", g)
	}
	for file := range g.Inside.Files {
		if strings.HasPrefix(file, secretFolder) {
			t.Errorf("%s is left in the template", file)
		}
	}
	if left := files.all(); len(left) != 0 {
		t.Errorf("these files stay on the nodes: %q", left)
	}
	if s.lab.Guest(9000).Config["name"] != "somebody else" {
		t.Error("the machine of somebody else was changed")
	}
	if rows := s.names(`SELECT action || ' ' || status || ' ' || user_email FROM audit_logs WHERE resource_type = 'balancer_template'`); !slices.Equal(rows, []string{"prepare success mara@example.test"}) {
		t.Errorf("the log: %q", rows)
	}
	if got := s.ask("root", "GET", "/k8s/runs", nil); strings.Contains(got.Body.String(), "balancer") {
		t.Errorf("the run shows among those of Kubernetes: %s", got.Body)
	}

	// A second one replaces the first. One of the provider stays, whatever happens.
	s.lab.Put(9100, lab.Guest{Kind: "qemu", Node: "pve1", Config: object{"name": "mine", "template": 1, "agent": "1", "smbios1": "uuid=aa", "scsi0": "disks:base-9100-disk-0,size=4G", "ide2": "disks:vm-9100-cloudinit,media=cdrom"}})
	s.want(200, "root", "PUT", platforms+"/c1", settings(object{"ownTemplates": []int{9100}}))
	before := s.lab.Guest(9100).Config
	if status, log := s.prepare("root"); status != "done" {
		t.Fatalf("%s\n%s", status, log)
	}
	if got := s.templates(); !slices.Equal(got, []string{"pve1 9003 ours ready", "pve1 9100 theirs ready", "pve2 9004 ours ready"}) {
		t.Errorf("after the second one: %q", got)
	}
	if s.lab.Guest(9001) != nil || s.lab.Guest(9002) != nil || fmt.Sprint(s.lab.Guest(9100).Config) != fmt.Sprint(before) {
		t.Errorf("the machines are %v", s.lab.Numbers())
	}

	// The old one is not ours any more: somebody made another machine under its number.
	s.lab.Put(9003, lab.Guest{Kind: "qemu", Node: "pve1", Config: object{"name": "new", "template": 1, "description": fmt.Sprint(s.lab.Guest(9003).Config["description"]), "smbios1": "uuid=bb"}})
	status, log = s.prepare("root")
	if status != "done" || s.lab.Guest(9003) == nil || s.lab.Guest(9004) != nil || !strings.Contains(log, "warning: ") {
		t.Errorf("%s: the machines are %v\n%s", status, s.lab.Numbers(), log)
	}
	if got := s.templates(); !slices.Contains(got, "pve1 9003 ours old") {
		t.Errorf("what could not be deleted is forgotten: %q", got)
	}
}

// On a shared storage one template is for all nodes.
func TestPrepareShared(t *testing.T) {
	s := newStage(t)
	s.prepares()
	s.lab.Shared()
	s.lab.Power("pve1", false)
	if status, log := s.prepare("root"); status != "done" {
		t.Fatalf("%s\n%s", status, log)
	}
	if got := s.templates(); !slices.Equal(got, []string{"pve2 9000 ours ready"}) {
		t.Errorf("the templates: %q", got)
	}
	if got := s.list("root")[0]; got["ready"] != true {
		t.Errorf("the cluster: %v", got)
	}
}

// What stops the work before it makes anything.
func TestPrepareChecks(t *testing.T) {
	s := newStage(t)
	files := s.prepares()
	for name, one := range map[string]struct {
		spoil, heal func()
		says        string
	}{
		"a firewall that is off":   {func() { s.lab.Firewall(false) }, func() { s.lab.Firewall(true) }, "firewall of the cluster is off"},
		"a node that is off":       {func() { s.lab.Power("pve2", false) }, func() { s.lab.Power("pve2", true) }, "pve2 is off"},
		"a missing right":          {func() { s.lab.Denied("VM.GuestAgent.Unrestricted", "VM.Clone") }, func() { s.lab.Denied() }, "VM.Clone, VM.GuestAgent.Unrestricted"},
		"the network":              {func() { s.lab.Denied("SDN.Use /sdn/zones/localnetwork/vmbr0") }, func() { s.lab.Denied() }, "SDN.Use on /sdn/zones/localnetwork/vmbr0"},
		"the image":                {func() { s.lab.Denied("Sys.AccessNetwork /nodes/pve2", "Sys.Modify") }, func() { s.lab.Denied() }, "Sys.AccessNetwork on /nodes/pve2"},
		"the storage for images":   {func() { s.lab.Denied("Datastore.AllocateTemplate") }, func() { s.lab.Denied() }, "Datastore.AllocateTemplate on /storage/local"},
		"the storage for snippets": {func() { s.lab.Denied("Datastore.AllocateSpace /storage/local", "Datastore.Allocate") }, func() { s.lab.Denied() }, "Datastore.AllocateSpace on /storage/local"},
		"a bridge": {func() {
			s.exec(`UPDATE balancer_platforms SET network = network || '{"bridge": "vmbr7"}'`)
		}, func() { s.exec(`UPDATE balancer_platforms SET network = network || '{"bridge": "vmbr0"}'`) }, "“vmbr7”"},
	} {
		one.spoil()
		status, log := s.prepare("root")
		one.heal()
		if status != "failed" || !strings.Contains(log, one.says) {
			t.Errorf("%s: %s\n%s", name, status, log)
		}
		if got := s.lab.Numbers(); slices.ContainsFunc(got, func(n int) bool { return n >= 9000 }) {
			t.Errorf("%s: the machines are %v", name, got)
		}
	}
	s.exec(`UPDATE balancer_platforms SET paused = true`)
	if r := s.ask("root", "POST", platforms+"/c1/prepare", nil); r.Code != 409 || r.text("code") != "BALANCERS_PAUSED" {
		t.Errorf("while it rests: %d %s", r.Code, r.Body)
	}
	s.exec(`DELETE FROM balancer_platforms`)
	if r := s.ask("root", "POST", platforms+"/c1/prepare", nil); r.Code != 409 {
		t.Errorf("without settings: %d %s", r.Code, r.Body)
	}
	if left := files.all(); len(left) != 0 {
		t.Errorf("these files stay on the nodes: %q", left)
	}
}

// Without a way to the package server the agent never answers. The work says so, can go on
// after somebody has set a proxy, and can be taken back.
func TestPrepareWithoutInternet(t *testing.T) {
	s := newStage(t)
	files := s.prepares()
	with := s.lab.Fresh
	s.lab.Fresh = func(vmid int, config map[string]any) *lab.Inside { return nil }
	patience = 50 * time.Millisecond
	t.Cleanup(func() { patience = usualPatience })
	s.want(200, "root", "PUT", platforms+"/c1", settings(object{"nodes": []string{"pve1"}}))
	status, log := s.prepare("root")
	if status != "failed" || !strings.Contains(log, "did not reach the package server") || !strings.Contains(log, "proxy") {
		t.Fatalf("%s\n%s", status, log)
	}
	if got := s.templates(); !slices.Equal(got, []string{"pve1 9000 ours making"}) {
		t.Errorf("the templates: %q", got)
	}
	if rows := s.names(`SELECT status || ' ' || coalesce(details->>'step', '') FROM audit_logs WHERE resource_type = 'balancer_template'`); !slices.Equal(rows, []string{"failure Machine"}) {
		t.Errorf("the log: %q", rows)
	}
	// It cannot be continued by somebody who may not make machines.
	if got := s.ask("ann", "POST", platforms+"/c1/prepare/continue", nil).Code; got != 403 {
		t.Errorf("a tenant goes on: %d", got)
	}
	s.lab.Change(9000, func(g *lab.Guest) { g.Silent, g.Inside = false, &lab.Inside{} })
	s.want(202, "root", "POST", platforms+"/c1/prepare/continue", nil)
	if status, log = s.work(); status != "done" || !slices.Equal(s.templates(), []string{"pve1 9000 ours ready"}) {
		t.Fatalf("%s %q\n%s", status, s.templates(), log)
	}

	s.want(200, "root", "PUT", platforms+"/c1", settings(object{"nodes": []string{"pve1"}, "aptProxy": "http://proxy.example.test:3128"}))
	var file string
	s.lab.Fresh = func(vmid int, config map[string]any) *lab.Inside {
		files.mu.Lock()
		for _, text := range files.files {
			file = text
		}
		files.mu.Unlock()
		return nil
	}
	if status, log = s.prepare("root"); status != "failed" {
		t.Fatalf("%s\n%s", status, log)
	}
	if !strings.Contains(file, "  http_proxy: http://proxy.example.test:3128\n") {
		t.Errorf("the file of the first start has no proxy:\n%s", file)
	}
	s.want(202, "root", "POST", platforms+"/c1/prepare/undo", nil)
	if status, log = s.work(); status != "undone" || s.lab.Guest(9001) != nil || len(files.all()) != 0 || !slices.Equal(s.templates(), []string{"pve1 9000 ours ready"}) {
		t.Errorf("%s %q, %v\n%s", status, s.templates(), s.lab.Numbers(), log)
	}

	// A package that did not come is a reason to stop too.
	s.lab.Fresh = func(vmid int, config map[string]any) *lab.Inside {
		in := with(vmid, config)
		in.Missing = []string{"haproxy"}
		return in
	}
	if status, log = s.prepare("root"); status != "failed" || !strings.Contains(log, "missing: haproxy") {
		t.Errorf("%s\n%s", status, log)
	}
	// So is a program that does not read our files. The one before still serves.
	s.lab.Fresh = func(vmid int, config map[string]any) *lab.Inside {
		in := with(vmid, config)
		in.Refuses = "[ALERT] unknown keyword"
		return in
	}
	if status, log = s.prepare("root"); status != "failed" || !strings.Contains(log, "[ALERT] unknown keyword") || !slices.Contains(s.templates(), "pve1 9000 ours ready") {
		t.Errorf("%s %q\n%s", status, s.templates(), log)
	}
	// The next one that works also takes away what the others left.
	s.lab.Fresh = with
	if status, log = s.prepare("root"); status != "done" || len(s.templates()) != 1 || len(files.all()) != 0 {
		t.Errorf("%s %q, files %q\n%s", status, s.templates(), files.all(), log)
	}
	if got := s.lab.Numbers(); len(slices.DeleteFunc(got, func(n int) bool { return n < 9000 })) != 1 {
		t.Errorf("the machines are %v", got)
	}
}

// Whatever answer is lost, one machine is made for one template, and never two.
func TestPrepareLostAnswers(t *testing.T) {
	for _, lost := range []string{"POST /nodes/pve1/storage/local/download-url", "POST /nodes/pve1/qemu", "PUT /nodes/pve1/qemu/9000/resize", "POST /nodes/pve1/qemu/9000/status/start", "POST /nodes/pve1/qemu/9000/status/shutdown",
		"POST /nodes/pve1/qemu/9000/config", "POST /nodes/pve1/qemu/9000/template"} {
		t.Run(lost, func(t *testing.T) {
			t.Parallel()
			s := newStage(t)
			s.prepares()
			s.want(200, "root", "PUT", platforms+"/c1", settings(object{"nodes": []string{"pve1"}}))
			times := 0
			s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
				if method+" "+path != lost {
					return nil
				}
				if times++; times > 1 {
					return nil
				}
				return &lab.Trouble{Lost: true}
			}
			status, log := s.prepare("root")
			for tries := 0; status == "failed" && tries < 2; tries++ {
				s.want(202, "root", "POST", platforms+"/c1/prepare/continue", nil)
				status, log = s.work()
			}
			if status != "done" || times == 0 || !slices.Equal(s.templates(), []string{"pve1 9000 ours ready"}) {
				t.Errorf("%s after %d calls: %q\n%s", status, times, s.templates(), log)
			}
			if got := s.lab.Numbers(); !slices.Equal(got, []int{105, 106, 107, 205, 9000}) {
				t.Errorf("the machines are %v", got)
			}
		})
	}
}

func TestImageOnce(t *testing.T) {
	s := newStage(t)
	s.prepares()
	s.lab.Library("local", "import/"+cloudimage.File)
	if status, log := s.prepare("root"); status != "done" {
		t.Fatalf("%s\n%s", status, log)
	}
	for _, call := range s.lab.Changes() {
		if strings.Contains(call, "download-url") {
			t.Errorf("an image that is there is downloaded again: %s", call)
		}
	}
}

package k8sbuild

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/cloudimage"
	"github.com/fakebizprez/proxcenter-go/backend/gateway"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sbricks"
	"github.com/fakebizprez/proxcenter-go/backend/k8scharts"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/outside"
)

type obj = map[string]any

type fixture struct {
	t    *testing.T
	k    *api.Kit
	pve  *k8stest.PVE
	lab  *k8stest.Machines
	kube *k8stest.Server
	runs *k8sruns.Engine
}

func setUp(t *testing.T) *fixture {
	k := apitest.New(t)
	f := &fixture{t: t, pve: k8stest.NewPVE(t), kube: k8stest.New(t)}
	f.kube.Live()
	f.lab = k8stest.NewMachines(f.pve, f.kube)
	t.Cleanup(f.lab.Close)
	f.pve.Register(t, k, "lab")
	f.lab.Nodes(t, k, "lab")
	f.serve(k)
	return f
}

// serve starts the parts of the server that build clusters.
func (f *fixture) serve(k *api.Kit) {
	f.k, f.runs = k, k8sruns.Of(k)
	outside.Of(k).RoundTripper = k8stest.Releases{}
	for _, register := range []func(*api.Kit){k8sruns.Register, k8sbricks.Register, k8scharts.Register, Register} {
		register(k)
	}
	n := NetworkOf(k)
	n.SSH, n.API, n.Pause = f.lab.At, func(string) string { return f.kube.URL }, 2*time.Millisecond
	n.Taken = func(_ context.Context, address string) bool { return f.lab.MachineAt(address) }
}

// wish is a cluster with some servers and workers.
func wish(servers, workers int) obj {
	machines := []obj{}
	for i := range servers + workers {
		m := obj{"role": "server", "node": []string{"a", "b"}[i%2], "address": fmt.Sprintf("10.0.0.%d", 11+i)}
		if i >= servers {
			m["role"] = "worker"
		}
		machines = append(machines, m)
	}
	return obj{"name": "one", "connectionId": "lab", "storage": "fast", "imageStorage": "local", "snippetStorage": "local", "bridge": "vmbr0", "vlan": 20, "cidr": "10.0.0.0/24", "gateway": "10.0.0.1", "vip": "10.0.0.10", "machines": machines}
}

// ask calls a handler as someone, and waits for its run.
func (f *fixture) ask(user string, do func(*api.Call) error, body any, params ...string) (run, answer string, err error) {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	c := apitest.Call(f.t, f.k, string(raw), "id", f.cluster())
	for i := 0; i < len(params); i += 2 {
		if params[i] == "id" {
			c.R.SetPathValue("id", params[i+1])
			continue
		}
		q := c.R.URL.Query()
		q.Set(params[i], params[i+1])
		c.R.URL.RawQuery = q.Encode()
	}
	c.Caller.UserID = user
	if err := do(c); err != nil {
		return "", "", err
	}
	answer = c.W.(*httptest.ResponseRecorder).Body.String()
	var out struct{ Data struct{ RunID string } }
	_ = json.Unmarshal([]byte(answer), &out)
	f.runs.Wait()
	return out.Data.RunID, answer, nil
}

func (f *fixture) cluster() (id string) {
	_ = f.k.DB.QueryRow(f.t.Context(), `SELECT id FROM kubernetes_clusters WHERE name = 'one'`).Scan(&id)
	return id
}

// works is ask for a run that must end well. It returns all that is stored of it.
func (f *fixture) works(do func(*api.Call) error, body any, params ...string) string {
	f.t.Helper()
	run, _, err := f.ask("root", do, body, params...)
	if err != nil {
		f.t.Fatal(said(err))
	}
	status, story := k8stest.Story(f.t, f.k, run)
	if status != k8sruns.Done {
		f.t.Fatalf("%s: %s\n%s", status, story, strings.Join(f.lab.Heard(), "\n"))
	}
	return story
}

// fails is ask for a run that must fail.
func (f *fixture) fails(do func(*api.Call) error, body any, params ...string) (run, story string) {
	f.t.Helper()
	run, _, err := f.ask("root", do, body, params...)
	if err != nil {
		f.t.Fatal(said(err))
	}
	status, story := k8stest.Story(f.t, f.k, run)
	if status != k8sruns.Failed {
		f.t.Fatalf("it is %s: %s", status, story)
	}
	return run, story
}

func (f *fixture) resume(run string, undo bool) (status, story string) {
	f.t.Helper()
	if err := f.runs.Resume(apitest.Call(f.t, f.k, "", "run", run), undo); err != nil {
		f.t.Fatal(said(err))
	}
	f.runs.Wait()
	return k8stest.Story(f.t, f.k, run)
}

func (f *fixture) count(query string) (n int) {
	f.t.Helper()
	if err := f.k.DB.QueryRow(f.t.Context(), query).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *fixture) vms() (all []string) {
	f.pve.Look(func() {
		for id, vm := range f.pve.VMs {
			all = append(all, fmt.Sprintf("%d %s", id, vm.Config["name"]))
		}
	})
	slices.Sort(all)
	return all
}

// kept are the secrets of a cluster as they are stored.
func (f *fixture) kept() (s secrets) {
	f.t.Helper()
	var sealed string
	if err := f.k.DB.QueryRow(f.t.Context(), `SELECT secret_enc FROM k8s_builds`).Scan(&sealed); err != nil {
		f.t.Fatal(err)
	}
	text, err := f.k.Keys.Decrypt(sealed)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(text), &s); err != nil {
		f.t.Fatal(err)
	}
	return s
}

func TestBuild(t *testing.T) {
	f := setUp(t)
	f.pve.VMs[100] = &k8stest.VM{Node: "a", Config: map[string]string{"name": "someone-else"}}
	want := wish(3, 2)
	want["addOns"] = []obj{{"brick": "metallb", "options": obj{"range": "10.0.0.50-10.0.0.60", "cidr": "10.0.0.0/24", "gateway": "10.0.0.1"}}}
	story := f.works(build, want)

	if got := strings.Join(f.vms(), ", "); got != "100 someone-else, 101 one-cp-1, 102 one-cp-2, 103 one-cp-3, 104 one-worker-1, 105 one-worker-2" {
		t.Fatalf("the machines are %s", got)
	}
	vm := f.pve.VMs[104].Config
	for key, value := range map[string]string{"tags": "proxcenter;one", "net0": "virtio,bridge=vmbr0,tag=20", "ipconfig0": "ip=10.0.0.14/24,gw=10.0.0.1", "cores": "2", "memory": "4096", "scsihw": "virtio-scsi-single",
		"scsi0": "fast:0,import-from=local:import/" + cloudimage.File + ",discard=on,iothread=1", "ciuser": "proxcenter", "cicustom": ""} {
		if vm[key] != value {
			t.Errorf("%s is %q", key, vm[key])
		}
	}
	calls := strings.Join(f.pve.Calls(), "\n")
	if strings.Count(calls, "download-url checksum="+cloudimage.Sum+" checksum-algorithm=sha256") != 2 {
		t.Errorf("the image was not fetched once for each node:\n%s", calls)
	}
	if f.lab.Snippets() != 0 {
		t.Error("the files of the first start are still on the nodes")
	}

	first, second, w := f.lab.Machine("one-cp-1"), f.lab.Machine("one-cp-2"), f.lab.Machine("one-worker-1")
	s := f.kept()
	for m, parts := range map[*k8stest.Machine][]string{
		first:  {`"cluster-init": true`, `"tls-san": [`, `"10.0.0.10"`, `"servicelb"`, `"node-ip": "10.0.0.11"`},
		second: {`"server": "https://10.0.0.10:6443"`, `"token": "K10`, `"node-name": "one-cp-2"`},
		w:      {`"server": "https://10.0.0.10:6443"`, `"token": "K10`},
	} {
		for _, part := range parts {
			if !strings.Contains(m.Files[configFile], part) {
				t.Errorf("%s has no %s in\n%s", m.Name, part, m.Files[configFile])
			}
		}
		if m.Version != "v1.37.4+k3s1" {
			t.Errorf("%s runs %s", m.Name, m.Version)
		}
	}
	if !strings.Contains(first.Files[vipFile], `"value":"10.0.0.10"`) || strings.Contains(w.Files[configFile], "tls-san") || w.Files[vipFile] != "" {
		t.Error("the shared address is not where it belongs")
	}
	if !strings.Contains(w.Files["/etc/systemd/system/k3s-agent.service"], "k3s agent") {
		t.Errorf("the worker has %v", w.Files)
	}

	// Nothing secret is in a command, in the log, or readable in the database.
	hostKeys := f.lab.Inputs()
	if !strings.Contains(hostKeys, "ed25519_private") || !strings.Contains(hostKeys, s.Token) {
		t.Error("the secrets did not go in as input")
	}
	for what, text := range map[string]string{"the commands": f.lab.Commands(), "the run": story, "the calls to Proxmox": calls} {
		for _, secret := range []string{s.Token, strings.TrimPrefix(s.Token[strings.LastIndex(s.Token, ":"):], ":"), "PRIVATE KEY", k8stest.Token} {
			if strings.Contains(text, secret) {
				t.Errorf("%s have %q", what, secret)
			}
		}
	}
	if n := f.count(`SELECT count(*) FROM k8s_runs WHERE secret_enc IS NOT NULL`); n != 0 {
		t.Errorf("%d runs still have their secrets", n)
	}

	if n := f.count(`SELECT count(*) FROM kubernetes_cluster_nodes n JOIN kubernetes_clusters c ON c.id = n.cluster_id WHERE c.source = 'deployed' AND c.distro = 'k3s' AND c.provisioning_run_id IS NOT NULL AND n.vmid BETWEEN 101 AND 105`); n != 5 {
		t.Errorf("%d nodes are known", n)
	}
	if n := f.count(`SELECT count(*) FROM k8s_infra_bricks WHERE brick = 'metallb' AND status = 'installed'`); n != 1 {
		status, all := k8stest.Story(t, f.k, "")
		t.Errorf("MetalLB is not installed: %s %s\n%s", status, all, story)
	}
	if _, _, err := f.ask("root", build, wish(1, 0)); said(err) != `{"error":"cluster_name_taken"}` {
		t.Errorf("the same name again: %v", err)
	}
}

// What was made before a failure is used again, and never made twice.
func TestBuildGoesOn(t *testing.T) {
	f := setUp(t)
	f.lab.Fail("pxc-fetch one-worker-1", "no way to github.com")
	run, story := f.fails(build, wish(1, 1))
	if !strings.Contains(story, "no way to github.com") || len(f.vms()) != 2 {
		t.Fatalf("%v: %s", f.vms(), story)
	}
	f.lab.Fail("pxc-fetch one-worker-1", "")
	if status, story := f.resume(run, false); status != k8sruns.Done {
		t.Fatalf("%s: %s", status, story)
	}
	calls := strings.Join(f.pve.Calls(), "\n")
	if strings.Count(calls, "POST /nodes/a/qemu ") != 1 || strings.Count(calls, "POST /nodes/b/qemu ") != 1 || f.cluster() == "" {
		t.Errorf("Proxmox got\n%s", calls)
	}
	if n := slices.Index(f.lab.Heard(), "one-cp-1 pxc-start k3s"); n < 0 || slices.Contains(f.lab.Heard()[n+1:], "one-cp-1 pxc-start k3s") {
		t.Error("the first server was started twice")
	}
}

// A creation whose answer is lost is found by its identifier.
func TestLostAnswer(t *testing.T) {
	f := setUp(t)
	f.pve.Lose("POST /nodes/a/qemu", true)
	story := f.works(build, wish(1, 0))
	if got := f.vms(); len(got) != 1 || !strings.Contains(story, "did not answer") {
		t.Errorf("%v: %s", got, story)
	}
}

// Undo destroys the machines of the run, and nothing that only looks like one.
func TestUndo(t *testing.T) {
	f := setUp(t)
	f.lab.Fail("pxc-start", "no")
	run, _ := f.fails(build, wish(3, 1))
	// Someone destroyed one machine, and gave its number and name to another.
	f.pve.Look(func() {
		f.pve.VMs[101] = &k8stest.VM{Node: "b", Running: true, Config: map[string]string{"name": "one-cp-2", "tags": "proxcenter;one", "smbios1": "uuid=11111111-1111-4111-8111-111111111111"}}
		f.pve.VMs[102].Config["name"] = "renamed"
	})
	status, story := f.resume(run, true)
	if got := strings.Join(f.vms(), ", "); status != k8sruns.Undone || got != "101 one-cp-2, 102 renamed" || strings.Count(story, "is not touched") != 2 {
		t.Errorf("%s: %s\n%s", status, got, story)
	}
	if n := f.count(`SELECT (SELECT count(*) FROM k8s_builds) + (SELECT count(*) FROM k8s_machines)`); n != 0 {
		t.Errorf("%d rows are left", n)
	}
	if !strings.Contains(strings.Join(f.pve.Calls(), "\n"), "DELETE /nodes/a/qemu/100") {
		t.Errorf("Proxmox got %v", f.pve.Calls())
	}
	f.lab.Fail("pxc-start", "")
	f.works(build, wish(1, 0)) // the name is free again
}

// A server that stops leaves the run interrupted. The next one goes on only when
// someone says so.
func TestRestart(t *testing.T) {
	f := setUp(t)
	hold, held := make(chan struct{}), make(chan struct{})
	machine := f.pve.Machine
	f.pve.Machine = func(what string, vmid int, vm k8stest.VM) {
		machine(what, vmid, vm)
		if what == "made" && vmid == 101 {
			close(held)
			<-hold
		}
	}
	raw, _ := json.Marshal(wish(1, 1))
	c := apitest.Call(t, f.k, string(raw))
	if err := build(c); err != nil {
		t.Fatal(said(err))
	}
	<-held
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { defer close(ended); f.runs.Work(ctx) }()
	stop()
	time.Sleep(20 * time.Millisecond)
	close(hold)
	<-ended
	status, story := k8stest.Story(t, f.k, "")
	if status != k8sruns.Interrupted || !strings.Contains(story, "The server stopped") {
		t.Fatalf("%s: %s", status, story)
	}
	if got := f.vms(); len(got) != 2 {
		t.Fatalf("the machines are %v", got)
	}
	f.pve.Machine = machine
	front := gateway.New(http.NotFoundHandler())
	next, err := api.New(api.Config{DB: f.k.DB, Log: f.k.Log, Keys: f.k.Keys, Sessions: f.k.Sessions, Front: front, Getenv: f.k.Getenv})
	if err != nil {
		t.Fatal(err)
	}
	f.serve(next)
	var run string
	if err := next.DB.QueryRow(t.Context(), `SELECT id FROM k8s_runs`).Scan(&run); err != nil {
		t.Fatal(err)
	}
	if status, story := f.resume(run, false); status != k8sruns.Done || len(f.vms()) != 2 || strings.Count(strings.Join(f.pve.Calls(), "\n"), " smbios1=") != 2 {
		t.Errorf("%s: %v\n%s", status, f.vms(), story)
	}
}

// Without a place for the host keys, the first key of a machine is taken as it is,
// when someone agreed to that. Any other key is refused from then on.
func TestFirstKey(t *testing.T) {
	f := setUp(t)
	want := wish(1, 1)
	want["snippetStorage"], want["acceptFirstKey"] = "", true
	f.lab.Fail("pxc-fetch one-worker-1", "no")
	run, story := f.fails(build, want)
	if !strings.Contains(story, "taken as it is") || strings.Contains(strings.Join(f.pve.Calls(), "\n"), "cicustom") {
		t.Errorf("%s", story)
	}
	apitest.Exec(t, f.k, `UPDATE k8s_machines SET host_key = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' WHERE name = 'one-worker-1'`)
	f.lab.Fail("pxc-fetch one-worker-1", "")
	before := len(f.lab.Heard())
	if status, story := f.resume(run, false); status != k8sruns.Failed || !strings.Contains(story, "key") || slices.ContainsFunc(f.lab.Heard()[before:], func(s string) bool { return strings.HasPrefix(s, "one-worker-1") }) {
		t.Errorf("a machine with another key: %s: %s", status, story)
	}
}

// A machine that shows another key than the one it was given is not spoken to.
func TestWrongKey(t *testing.T) {
	f := setUp(t)
	f.lab.Impostor = "10.0.0.12"
	_, story := f.fails(build, wish(1, 1))
	if slices.ContainsFunc(f.lab.Heard(), func(s string) bool { return strings.HasPrefix(s, "one-worker-1") }) || !strings.Contains(story, "key") {
		t.Errorf("%s", story)
	}
}

func TestLayout(t *testing.T) {
	f := setUp(t)
	for name, c := range map[string]struct {
		change func(obj)
		want   string
	}{
		"two servers":             {func(o obj) { o["machines"] = wish(2, 0)["machines"] }, `"field":"machines"`},
		"no shared address":       {func(o obj) { o["vip"] = "" }, `"field":"vip"`},
		"an address twice":        {func(o obj) { o["vip"] = "10.0.0.12" }, `"address":"10.0.0.12"`},
		"an address elsewhere":    {func(o obj) { o["gateway"] = "10.0.1.1" }, `"field":"gateway"`},
		"the broadcast address":   {func(o obj) { o["gateway"] = "10.0.0.255" }, `"field":"gateway"`},
		"a name for a command":    {func(o obj) { o["name"] = "one;id" }, `"field":"name"`},
		"a bridge for a command":  {func(o obj) { o["bridge"] = "vmbr0,firewall=0" }, `"field":"bridge"`},
		"pods where nodes are":    {func(o obj) { o["podCidr"] = "10.0.0.0/16" }, `"field":"podCidr"`},
		"a small machine":         {func(o obj) { o["workers"] = obj{"cores": 1, "memory": 512, "disk": 20} }, `"field":"workers"`},
		"an unconfirmed key":      {func(o obj) { o["snippetStorage"] = "" }, `first_key_unconfirmed`},
		"no such version":         {func(o obj) { o["version"] = "v1.37.99+k3s1" }, `unknown_version`},
		"a storage without disks": {func(o obj) { o["storage"] = "local" }, `"content":"images"`},
		"a key with a command": {func(o obj) {
			o["sshKeys"] = `command="id" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHUjgLXGq3yX5kqg2q3x0H8r0l3r1w5vXg2c3b1qYb3d me`
		}, `"field":"sshKeys"`},
		"a pasted token": {func(o obj) {
			o["addOns"] = []obj{{"brick": "csi", "options": obj{"storages": []string{"fast"}, "pastedToken": obj{"tokenId": "a@pve!b", "secret": "x"}}}}
		}, `"field":"addOns"`},
		"a number in use": {func(o obj) { o["machines"].([]obj)[0]["vmid"] = 100 }, `vmid_taken`},
	} {
		f.pve.VMs[100] = &k8stest.VM{Node: "a", Config: map[string]string{}}
		want := wish(3, 1)
		c.change(want)
		if _, _, err := f.ask("root", build, want); err == nil || !strings.Contains(said(err), c.want) {
			t.Errorf("%s: %v", name, said(err))
		}
	}
	if len(f.pve.Calls()) > 0 || f.count(`SELECT count(*) FROM k8s_runs`) > 0 {
		t.Error("something was made")
	}
}

func TestPlaces(t *testing.T) {
	f := setUp(t)
	const with = `{"node":"a","online":true,"disks":["fast"],"images":["local"],"snippets":["local"],"bridges":["vmbr0"]}`
	if _, body, err := f.ask("root", showPlaces, nil, "connection", "lab"); err != nil || !strings.Contains(body, with) || !strings.Contains(body, `"ssh":true`) {
		t.Errorf("%v %s", err, body)
	}
	apitest.Exec(t, f.k, `UPDATE "Connection" SET "sshEnabled" = false`)
	if _, body, err := f.ask("root", showPlaces, nil, "connection", "lab"); err != nil || !strings.Contains(body, `"snippets":[]`) || !strings.Contains(body, `"ssh":false`) {
		t.Errorf("without SSH: %v %s", err, body)
	}
	k8stest.Person(t, f.k, "looks", "k8s.view", "connection.view")
	if _, _, err := f.ask("looks", showPlaces, nil, "connection", "lab"); err == nil || !strings.Contains(err.Error(), "k8s.provision") {
		t.Errorf("without the right: %v", err)
	}
}

func TestRights(t *testing.T) {
	f := setUp(t)
	all := []string{"k8s.provision", "k8s.manage", "k8s.view", "vm.create", "vm.delete", "connection.view"}
	k8stest.Person(t, f.k, "all", all...)
	for _, without := range []string{"k8s.provision", "vm.create", "vm.delete"} {
		k8stest.Person(t, f.k, "no-"+without, slices.DeleteFunc(slices.Clone(all), func(p string) bool { return p == without })...)
		if _, _, err := f.ask("no-"+without, build, wish(1, 0)); err == nil || !strings.Contains(err.Error(), "Permission denied: "+without) {
			t.Errorf("without %s: %v", without, err)
		}
	}
	if len(f.pve.Calls()) > 0 {
		t.Fatalf("Proxmox got %v", f.pve.Calls())
	}
	driver := wish(1, 0)
	driver["addOns"] = []obj{{"brick": "csi", "options": obj{"storages": []string{"fast"}}}}
	if _, _, err := f.ask("all", build, driver); err == nil || err.Error() != "connection_manage_required" {
		t.Errorf("a driver without connection.manage: %v", err)
	}
	run, _, err := f.ask("all", build, wish(1, 1))
	if err != nil {
		t.Fatal(said(err))
	}
	if status, story := k8stest.Story(t, f.k, run); status != k8sruns.Done {
		t.Fatalf("%s: %s", status, story)
	}
	for name, c := range map[string]struct {
		do     func(*api.Call) error
		body   any
		params []string
		needs  []string
	}{
		"add":     {addWorkers, obj{"machines": []obj{{"node": "a", "address": "10.0.0.30"}}}, nil, []string{"k8s.provision", "vm.create", "vm.delete"}},
		"remove":  {removeWorker, nil, []string{"name", "one-worker-1", "confirm", "one-worker-1"}, []string{"k8s.provision", "vm.delete"}},
		"upgrade": {upgrade, obj{"version": "v1.38.1+k3s1"}, nil, []string{"k8s.provision"}},
	} {
		for _, without := range c.needs {
			if _, _, err := f.ask("no-"+without, c.do, c.body, c.params...); err == nil || !strings.Contains(err.Error(), "Permission denied: "+without) {
				t.Errorf("%s without %s: %v", name, without, err)
			}
		}
	}
}

package k8stest

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// VM is a machine of the stand-in.
type VM struct {
	Node    string
	Config  map[string]string
	Running bool
}

// PVE is a stand-in for a Proxmox cluster that remembers what is made in it:
// users, rights and machines.
type PVE struct {
	URL string
	// Machine hears that a machine was made, started or destroyed.
	Machine func(what string, vmid int, vm VM)

	mu       sync.Mutex
	Nodes    []string
	Storages []map[string]any // as /nodes/{node}/storage answers them
	VMs      map[int]*VM
	Files    map[string]string // the content of storages, by "node storage:volume"
	Roles    map[string]string
	Users    []string
	Tokens   map[string]string // its secret, by "user!name"
	ACL      map[string]bool   // "path role who"
	refuse   map[string]int
	drop     map[string]bool
	calls    []string
	tasks    int
}

// NewPVE starts a stand-in with the nodes a and b.
func NewPVE(t *testing.T) *PVE {
	p := &PVE{Nodes: []string{"a", "b"}, VMs: map[int]*VM{}, Files: map[string]string{}, Roles: map[string]string{}, Tokens: map[string]string{}, ACL: map[string]bool{}, refuse: map[string]int{}, drop: map[string]bool{}}
	p.Storages = []map[string]any{
		{"storage": "fast", "content": "images,rootdir", "type": "lvmthin", "active": 1, "enabled": 1, "shared": 0, "avail": 1 << 42, "total": 1 << 43},
		{"storage": "local", "content": "import,snippets,iso", "type": "dir", "active": 1, "enabled": 1, "shared": 0, "avail": 1 << 40, "total": 1 << 41, "path": "/var/lib/vz"},
	}
	s := httptest.NewServer(p)
	t.Cleanup(s.Close)
	p.URL = s.URL
	return p
}

// Register adds the stand-in as a connection of the provider.
func (p *PVE) Register(t *testing.T, k *api.Kit, id string) {
	t.Helper()
	token, err := k.Keys.Encrypt("root@pam!t=x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ($1, 'lab', 'pve', $2, $3, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, id, p.URL, token); err != nil {
		t.Fatal(err)
	}
}

// Refuse makes a call, such as "POST /access/users", end with a status. 0 takes
// that back.
func (p *PVE) Refuse(call string, status int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refuse[call] = status
}

// Lose makes the stand-in do a call without an answer.
func (p *PVE) Lose(call string, on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.drop[call] = on
}

// Calls returns the calls so far that changed something, with their bodies.
func (p *PVE) Calls() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls)
}

// Look lets a test read and change what the stand-in has.
func (p *PVE) Look(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f()
}

func (p *PVE) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	raw, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(raw))
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		for k, v := range body {
			form.Set(k, fmt.Sprint(v))
		}
	}
	p.mu.Lock()
	call := r.Method + " " + path
	if r.Method != http.MethodGet {
		line := call
		for _, k := range slices.Sorted(maps.Keys(form)) {
			line += " " + k + "=" + form.Get(k)
		}
		p.calls = append(p.calls, line)
	}
	if status := p.refuse[call]; status != 0 {
		p.mu.Unlock()
		http.Error(w, `{"data":null,"message":"refused by the test"}`, status)
		return
	}
	answer, status, after := p.answer(r.Method, path, r.URL.Query(), form)
	drop := p.drop[call]
	p.mu.Unlock()
	if after != nil {
		after()
	}
	if drop {
		panic(http.ErrAbortHandler)
	}
	if status != 0 {
		http.Error(w, `{"data":null}`, status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": answer})
}

func (p *PVE) task(node, kind string, vmid int) string {
	p.tasks++
	return fmt.Sprintf("UPID:%s:%08X:00000001:65000000:%s:%d:root@pam:", node, p.tasks, kind, vmid)
}

func (p *PVE) said(what string, id int, vm VM) func() {
	vm.Config = maps.Clone(vm.Config)
	return func() {
		if p.Machine != nil {
			p.Machine(what, id, vm)
		}
	}
}

func (p *PVE) answer(method, path string, query, form url.Values) (answer any, status int, after func()) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	is := func(m, pattern string) bool {
		want := strings.Split(pattern, "/")
		if m != method || len(want) != len(parts) {
			return false
		}
		for i := range want {
			if want[i] != "*" && want[i] != parts[i] {
				return false
			}
		}
		return true
	}
	list := []any{}
	switch {
	case is("GET", "version"):
		return map[string]string{"version": "9.1.1", "release": "9.1"}, 0, nil
	case is("GET", "cluster/status"):
		list = append(list, map[string]any{"type": "cluster", "name": "lab"})
		for _, n := range p.Nodes {
			list = append(list, map[string]any{"type": "node", "name": n, "online": 1, "ip": "127.0.0.1"})
		}
		return list, 0, nil
	case is("GET", "cluster/resources"), is("GET", "nodes"):
		for _, n := range p.Nodes {
			list = append(list, map[string]any{"type": "node", "node": n, "status": "online", "maxcpu": 64, "maxmem": 1 << 40})
		}
		if parts[0] == "nodes" {
			return list, 0, nil
		}
		for _, id := range slices.Sorted(maps.Keys(p.VMs)) {
			vm := p.VMs[id]
			list = append(list, map[string]any{"type": "qemu", "id": "qemu/" + strconv.Itoa(id), "vmid": id, "node": vm.Node, "name": vm.Config["name"], "tags": vm.Config["tags"], "status": state(vm)})
		}
		return list, 0, nil
	case is("GET", "cluster/nextid"):
		if id, _ := strconv.Atoi(query.Get("vmid")); id != 0 {
			if p.VMs[id] != nil {
				return nil, http.StatusBadRequest, nil
			}
			return strconv.Itoa(id), 0, nil
		}
		id := 100
		for p.VMs[id] != nil {
			id++
		}
		return strconv.Itoa(id), 0, nil
	case is("GET", "access/roles"):
		for _, name := range slices.Sorted(maps.Keys(p.Roles)) {
			list = append(list, map[string]any{"roleid": name, "privs": p.Roles[name]})
		}
		return list, 0, nil
	case is("POST", "access/roles"):
		p.Roles[form.Get("roleid")] = form.Get("privs")
		return nil, 0, nil
	case is("DELETE", "access/roles/*"):
		delete(p.Roles, parts[2])
		return nil, 0, nil
	case is("GET", "access/users"):
		for _, u := range p.Users {
			list = append(list, map[string]any{"userid": u})
		}
		return list, 0, nil
	case is("POST", "access/users"):
		if slices.Contains(p.Users, form.Get("userid")) {
			return nil, http.StatusInternalServerError, nil
		}
		p.Users = append(p.Users, form.Get("userid"))
		return nil, 0, nil
	case is("DELETE", "access/users/*"):
		p.Users = slices.DeleteFunc(p.Users, func(u string) bool { return u == parts[2] })
		maps.DeleteFunc(p.Tokens, func(id, _ string) bool { return strings.HasPrefix(id, parts[2]+"!") })
		maps.DeleteFunc(p.ACL, func(id string, _ bool) bool { return strings.HasSuffix(id, " "+parts[2]) })
		return nil, 0, nil
	case is("GET", "access/users/*/token"):
		for id := range p.Tokens {
			if user, name, _ := strings.Cut(id, "!"); user == parts[2] {
				list = append(list, map[string]any{"tokenid": name})
			}
		}
		return list, 0, nil
	case is("POST", "access/users/*/token/*"):
		id := parts[2] + "!" + parts[4]
		if p.Tokens[id] != "" {
			return nil, http.StatusInternalServerError, nil
		}
		p.tasks++
		p.Tokens[id] = fmt.Sprintf("driver-secret-%04d", p.tasks)
		return map[string]any{"value": p.Tokens[id], "full-tokenid": id}, 0, nil
	case is("DELETE", "access/users/*/token/*"):
		delete(p.Tokens, parts[2]+"!"+parts[4])
		return nil, 0, nil
	case is("GET", "access/acl"):
		for _, id := range slices.Sorted(maps.Keys(p.ACL)) {
			f := strings.Fields(id)
			list = append(list, map[string]any{"path": f[0], "roleid": f[1], "ugid": f[2]})
		}
		return list, 0, nil
	case is("PUT", "access/acl"):
		for _, who := range []string{form.Get("users"), form.Get("tokens")} {
			if key := form.Get("path") + " " + form.Get("roles") + " " + who; form.Get("delete") == "1" {
				delete(p.ACL, key)
			} else if who != "" {
				p.ACL[key] = true
			}
		}
		return nil, 0, nil
	case is("GET", "nodes/*/storage"):
		for _, s := range p.Storages {
			if want := query.Get("content"); want == "" || slices.Contains(strings.Split(fmt.Sprint(s["content"]), ","), want) {
				list = append(list, s)
			}
		}
		return list, 0, nil
	case is("GET", "storage"):
		for _, s := range p.Storages {
			list = append(list, s)
		}
		return list, 0, nil
	case is("GET", "storage/*"):
		for _, s := range p.Storages {
			if s["storage"] == parts[1] {
				return s, 0, nil
			}
		}
		return nil, http.StatusInternalServerError, nil
	case is("GET", "nodes/*/network"):
		return []any{map[string]any{"iface": "vmbr0", "type": "bridge", "active": 1}}, 0, nil
	case is("GET", "cluster/sdn/vnets"):
		return list, 0, nil
	case is("GET", "nodes/*/storage/*/content"):
		for _, key := range slices.Sorted(maps.Keys(p.Files)) {
			node, volume, _ := strings.Cut(key, " ")
			if kind := p.Files[key]; node == parts[1] && strings.HasPrefix(volume, parts[3]+":") && (query.Get("content") == "" || query.Get("content") == kind) {
				list = append(list, map[string]any{"volid": volume, "content": kind, "size": 1 << 29})
			}
		}
		return list, 0, nil
	case is("DELETE", "nodes/*/storage/*/content/*"):
		delete(p.Files, parts[1]+" "+parts[5])
		return nil, 0, nil
	case is("POST", "nodes/*/storage/*/download-url"):
		p.Files[parts[1]+" "+parts[3]+":"+form.Get("content")+"/"+form.Get("filename")] = form.Get("content")
		return p.task(parts[1], "download", 0), 0, nil
	case is("GET", "nodes/*/tasks/*/status"):
		return map[string]any{"status": "stopped", "exitstatus": "OK", "upid": parts[3]}, 0, nil
	case is("GET", "nodes/*/tasks/*/log"), is("GET", "nodes/*/tasks"):
		return list, 0, nil
	case is("GET", "nodes/*/qemu"):
		for _, id := range slices.Sorted(maps.Keys(p.VMs)) {
			if vm := p.VMs[id]; vm.Node == parts[1] {
				list = append(list, map[string]any{"vmid": id, "name": vm.Config["name"], "tags": vm.Config["tags"], "status": state(vm)})
			}
		}
		return list, 0, nil
	case is("POST", "nodes/*/qemu"):
		id, _ := strconv.Atoi(form.Get("vmid"))
		if p.VMs[id] != nil {
			return nil, http.StatusInternalServerError, nil
		}
		vm := &VM{Node: parts[1], Config: map[string]string{}}
		for k := range form {
			if k != "vmid" {
				vm.Config[k] = form.Get(k)
			}
		}
		p.VMs[id] = vm
		return p.task(parts[1], "qmcreate", id), 0, p.said("made", id, *vm)
	}
	if len(parts) >= 4 && parts[0] == "nodes" && parts[2] == "qemu" {
		id, _ := strconv.Atoi(parts[3])
		vm := p.VMs[id]
		if vm == nil || vm.Node != parts[1] {
			return nil, http.StatusInternalServerError, nil
		}
		switch {
		case is("DELETE", "nodes/*/qemu/*"):
			if vm.Running {
				return nil, http.StatusInternalServerError, nil
			}
			delete(p.VMs, id)
			return p.task(parts[1], "qmdestroy", id), 0, p.said("destroyed", id, *vm)
		case is("GET", "nodes/*/qemu/*/config"):
			return vm.Config, 0, nil
		case is("PUT", "nodes/*/qemu/*/config"), is("POST", "nodes/*/qemu/*/config"):
			for k := range form {
				if k == "delete" {
					for name := range strings.SplitSeq(form.Get(k), ",") {
						delete(vm.Config, name)
					}
				} else {
					vm.Config[k] = form.Get(k)
				}
			}
			return nil, 0, nil
		case is("PUT", "nodes/*/qemu/*/resize"), is("PUT", "nodes/*/qemu/*/cloudinit"):
			return p.task(parts[1], "resize", id), 0, nil
		case is("GET", "nodes/*/qemu/*/status/current"):
			return map[string]any{"vmid": id, "name": vm.Config["name"], "status": state(vm)}, 0, nil
		case is("POST", "nodes/*/qemu/*/status/*"):
			vm.Running = parts[5] == "start" || parts[5] == "reboot"
			return p.task(parts[1], "qm"+parts[5], id), 0, p.said(parts[5], id, *vm)
		}
	}
	return nil, http.StatusNotImplemented, nil
}

func state(vm *VM) string {
	if vm.Running {
		return "running"
	}
	return "stopped"
}

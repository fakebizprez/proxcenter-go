package harness

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Fault is a way for the stand-in Proxmox server to misbehave.
type Fault int

// Faults.
const (
	Healthy      Fault = iota
	Down               // drops every connection
	Slow               // answers after longer than the client waits
	Unauthorized       // refuses the API token
)

// PVERefusal is an answer that refuses a call, for Answer.
type PVERefusal struct {
	Status  int
	Message string
}

// PVEPage is part of a list, which Proxmox answers with the length of the whole.
type PVEPage struct {
	Total int
	Data  any
}

// PVEReply works out an answer from the form that was sent, or from the query of
// a read, for Answer.
type PVEReply func(form url.Values) any

// PVEToken is the API token the stand-in accepts.
const PVEToken = "root@pam!harness=11111111-2222-3333-4444-555555555555"

// PVE stands in for a Proxmox VE 9 cluster. It logs every call.
//
// Its answers are written by hand from the published API schema and the
// examples in ProxCenter's tests. No real cluster has confirmed them yet.
type PVE struct {
	URL string

	mu      sync.Mutex
	fault   Fault
	answers map[string]any
	calls   []string
}

// NewPVE starts a stand-in for tests outside the harness.
func NewPVE(t testing.TB) *PVE { return newPVE(t) }

// Calls returns the calls since the last time, in a fixed order.
func (p *PVE) Calls() []string { return p.take() }

func newPVE(t testing.TB) *PVE {
	p := &PVE{answers: map[string]any{
		"GET /version":        obj{"version": "9.1.2", "release": "9.1", "repoid": "0123456789abcdef"},
		"GET /cluster/status": list{obj{"type": "cluster", "id": "cluster", "name": "lab", "nodes": 2, "quorate": 1, "version": 3}, node("pve1", 1, 1), node("pve2", 2, 0)},
		"GET /nodes":          list{pveNode("pve1"), pveNode("pve2")},
		"GET /cluster/resources": list{
			obj{"id": "qemu/100", "type": "qemu", "vmid": 100, "name": "web", "node": "pve1", "status": "running", "tags": "prod;web", "pool": "apps", "maxcpu": 4, "maxmem": 4294967296, "maxdisk": 34359738368, "cpu": 0.05, "mem": 2147483648, "disk": 0, "uptime": 86400, "template": 0},
			obj{"id": "lxc/200", "type": "lxc", "vmid": 200, "name": "dns", "node": "pve2", "status": "stopped", "tags": "infra", "maxcpu": 1, "maxmem": 536870912, "maxdisk": 8589934592, "cpu": 0, "mem": 0, "disk": 0, "uptime": 0, "template": 0},
			obj{"id": "node/pve1", "type": "node", "node": "pve1", "status": "online", "maxcpu": 16, "maxmem": 68719476736, "cpu": 0.1, "mem": 17179869184, "uptime": 864000},
			obj{"id": "storage/pve1/local", "type": "storage", "node": "pve1", "storage": "local", "status": "available", "plugintype": "dir", "content": "iso,vztmpl,backup", "shared": 0, "disk": 1073741824, "maxdisk": 107374182400},
		},
		"GET /nodes/pve1/qemu/100/config":        obj{"name": "web", "cores": 4, "memory": "4096", "lock": "backup", "digest": "0123456789abcdef0123456789abcdef01234567", "scsi0": "local-lvm:vm-100-disk-0,size=32G", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0"},
		"POST /nodes/pve1/qemu/100/status/start": "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:qmstart:100:root@pam!harness:",
	}}
	s := httptest.NewTLSServer(p)
	s.Config.ErrorLog = nil
	t.Cleanup(s.Close)
	p.URL = s.URL
	return p
}

type (
	obj  = map[string]any
	list = []any
)

func node(name string, id, local int) obj {
	return obj{"type": "node", "id": "node/" + name, "name": name, "nodeid": id, "ip": "127.0.0.1", "online": 1, "local": local, "level": ""}
}

func pveNode(name string) obj {
	return obj{"node": name, "id": "node/" + name, "type": "node", "status": "online", "cpu": 0.1, "maxcpu": 16, "mem": 17179869184, "maxmem": 68719476736, "disk": 10737418240, "maxdisk": 107374182400, "uptime": 864000, "level": "", "ssl_fingerprint": "AA:BB"}
}

// Answer sets the data returned for "METHOD /path".
func (p *PVE) Answer(call string, data any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answers[call] = data
}

// Data returns what is set for "METHOD /path".
func (p *PVE) Data(call string) any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.answers[call]
}

// Break sets how the server misbehaves.
func (p *PVE) Break(f Fault) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fault = f
}

func (p *PVE) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	p.mu.Lock()
	fault := p.fault
	data, known := p.answers[r.Method+" "+path]
	var form url.Values
	call := obj{"method": r.Method, "path": r.URL.EscapedPath(), "query": r.URL.Query(), "authorization": r.Header.Get("Authorization")}
	if len(body) > 0 {
		call["type"], call["body"] = r.Header.Get("Content-Type"), string(body)
		if fields, err := url.ParseQuery(string(body)); err == nil && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			call["body"], form = fields, fields
		}
	}
	p.calls = append(p.calls, encode(call))
	p.mu.Unlock()

	switch fault {
	case Down:
		panic(http.ErrAbortHandler)
	case Slow:
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		return
	case Unauthorized:
		http.Error(w, "authentication failure", http.StatusUnauthorized)
		return
	}
	if reply, ok := data.(PVEReply); ok {
		if r.Method == http.MethodGet {
			form = r.URL.Query()
		}
		data = reply(form)
	}
	if refusal, ok := data.(PVERefusal); ok {
		w.Header().Set("Content-Type", "application/json;charset=UTF-8")
		w.WriteHeader(refusal.Status)
		_ = json.NewEncoder(w).Encode(obj{"data": nil, "message": refusal.Message})
		return
	}
	if kind := r.URL.Query().Get("type"); path == "/cluster/resources" && kind != "" {
		data = ofType(data, kind)
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	if r.Header.Get("Authorization") != "PVEAPIToken="+PVEToken {
		w.WriteHeader(http.StatusUnauthorized)
	} else if !known {
		w.WriteHeader(http.StatusNotImplemented)
	}
	if page, ok := data.(PVEPage); ok {
		_ = json.NewEncoder(w).Encode(obj{"data": page.Data, "total": page.Total})
		return
	}
	_ = json.NewEncoder(w).Encode(obj{"data": data})
}

// ofType filters resources as Proxmox does: "vm" means both kinds of guest.
func ofType(data any, kind string) list {
	out := list{}
	resources, _ := data.(list)
	for _, r := range resources {
		t := r.(obj)["type"]
		if t == kind || kind == "vm" && (t == "qemu" || t == "lxc") {
			out = append(out, r)
		}
	}
	return out
}

// take returns the calls since the last time, in a fixed order because the
// server may make them at once.
func (p *PVE) take() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	calls := p.calls
	p.calls = nil
	sort.Strings(calls)
	return calls
}

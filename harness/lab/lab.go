// Package lab stands in for Proxmox VE clusters that remember what is done to
// them: guests are made, started, cloned, backed up and deleted, and backups lie
// in a vault that several clusters can share. The stand-in of package harness
// only repeats answers.
//
// It behaves as Proxmox's published source does. No real cluster has confirmed
// it yet.
package lab

import (
	"cmp"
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
	"time"
)

// Token is the API token a cluster accepts.
const Token = "root@pam!lab=11111111-2222-3333-4444-555555555555"

type obj = map[string]any

// Vault is a backup storage. Clusters that share one see the same backups.
type Vault struct {
	mu       sync.Mutex
	archives []*Archive
	made     int

	datastore, namespace string // of a BackupServer
}

// Archive is one backup.
type Archive struct {
	Name   string // such as "backup/vzdump-qemu-100-2026_12_24-10_00_00.vma.zst"
	Kind   string
	VMID   int
	Notes  string
	Time   int64
	Config obj
	// Protected says that nobody can delete it on a BackupServer. Check is what the last
	// look of that server found: "ok" when it is empty, "failed", or "none" without any.
	Protected bool
	Check     string

	wall *wall // the firewall of the guest, if it has one
}

// Archives returns the backups, the oldest first.
func (v *Vault) Archives() []Archive {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []Archive
	for _, a := range v.archives {
		out = append(out, *a)
	}
	return out
}

// Add puts a backup into the vault.
func (v *Vault) Add(a Archive) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.made++
	if a.Name == "" {
		a.Name = v.name(a)
	}
	v.archives = append(v.archives, &a)
}

// Each changes every backup in the vault.
func (v *Vault) Each(f func(*Archive)) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, a := range v.archives {
		f(a)
	}
}

// Guest is a machine or a container.
type Guest struct {
	Kind, Node, Status string
	Config             obj
	Pool               string // see Cluster.Pool
	Hidden             bool   // the account may not see it, so no list has it
	// Silent says that its guest agent does not answer. Dies says that it stops
	// right after its start. Stubborn says that it does not shut down. Fixed says
	// that its hardware changes only at its next start. Until then it also keeps a
	// disk that is taken off.
	Silent, Dies, Stubborn, Fixed bool
	// Since is when it was started. One that runs without it has been up for ten
	// minutes, whenever somebody asks.
	Since time.Time
	// Paused is one that was suspended. Proxmox still says that it runs.
	Paused bool
	// Snapshots are its snapshots, the oldest first.
	Snapshots []Snapshot
	// Inside is what the guest agent reaches, for a machine that runs commands.
	Inside *Inside

	runs   obj      // the configuration it runs with, when that is another one
	parent string   // the last snapshot
	off    []string // the volumes that it gives up at its next start
}

func (g *Guest) copy() *Guest {
	own := *g
	own.Config, own.runs = maps.Clone(g.Config), maps.Clone(g.runs)
	own.Snapshots, own.off = slices.Clone(g.Snapshots), slices.Clone(g.off)
	own.Inside = g.Inside.copy()
	return &own
}

// now is the configuration a guest runs with.
func (g *Guest) now() obj {
	if g.runs != nil && g.Status == "running" {
		return g.runs
	}
	return g.Config
}

// boot starts a guest.
func (g *Guest) boot() {
	g.settle()
	g.Status, g.Since, g.Paused = "running", time.Now(), false
	if g.Inside.boot(); g.Dies {
		g.Status = "stopped"
	}
}

// uptime is how long it runs, in seconds.
func (g *Guest) uptime() int {
	switch {
	case g.Status != "running":
		return 0
	case g.Since.IsZero():
		return 600
	}
	return int(time.Since(g.Since).Seconds())
}

// Trouble is what goes wrong with a call.
type Trouble struct {
	Lost    bool // it is done, but the connection breaks before the answer
	Away    bool // it is not done, and the connection breaks
	Status  int  // it is refused with this status and Message
	Message string
	Exit    string        // its task ends with this instead of OK, and does nothing
	Until   chan struct{} // its task runs until this is closed
}

// Cluster is one stand-in.
type Cluster struct {
	URL string
	// Trouble is asked before each call.
	Trouble func(method, path string, form url.Values) *Trouble
	// Purges lets a deletion take a guest out of backup jobs too, as a person does. For
	// everything that deletes by itself, that is a mistake.
	Purges bool
	// Changed is called after each change that was not refused.
	Changed func(call string)
	// Fresh returns the system of a machine that is made from an image, once its first
	// start is over. Without one, its guest agent never answers.
	Fresh func(vmid int, config map[string]any) *Inside
	// Replaces lets a restore take the place of a guest. Otherwise asking for that
	// fails the test.
	Replaces bool

	mu      sync.Mutex
	nodes   []string
	guests  map[int]*Guest
	vaults  map[string]*Vault
	files   map[string][]string // in libraries, see Library
	bridges []any
	servers []string // name servers of the nodes
	shared  bool     // the storage "disks"
	jobs    []obj
	ha      map[string]string
	tasks   map[string]obj
	logs    map[string]string // the first line of a task
	calls   []string
	made    int
	fire    fire
	net     *sdn
	pools   map[string][]int
	typed   map[int][]uint32
	down    map[string]bool
	held    map[string]int // who has a public address, see inside.go
	more    []obj          // storages, see storages.go
	denied  []string       // rights the account lacks
	split   bool           // it has no quorum
	numbers NextID         // see number.go
	used    map[int]bool   // numbers that a guest had
	tb      testing.TB
}

// New starts a cluster with one node called node and the storages "disks" and,
// for backups, those of vaults.
func New(t testing.TB, node string, vaults map[string]*Vault) *Cluster {
	t.Helper()
	c := &Cluster{nodes: []string{node}, guests: map[int]*Guest{}, vaults: vaults, ha: map[string]string{}, tasks: map[string]obj{}, logs: map[string]string{}, tb: t,
		bridges: []any{obj{"iface": "vmbr0", "type": "bridge", "bridge_ports": "eno1", "address": "10.0.0.2"}, obj{"iface": "vmbr9", "type": "bridge", "bridge_ports": ""}}}
	s := httptest.NewTLSServer(c)
	s.Config.ErrorLog = nil
	t.Cleanup(s.Close)
	c.URL = s.URL
	return c
}

// Connection is the body that adds the cluster to a server.
func (c *Cluster) Connection(name string) map[string]any {
	return map[string]any{"name": name, "type": "pve", "baseUrl": c.URL, "insecureTLS": true, "apiToken": Token}
}

// Put adds or replaces a guest.
func (c *Cluster) Put(vmid int, g Guest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if g.Node == "" {
		g.Node = c.nodes[0]
	}
	if g.Status == "" {
		g.Status = "stopped"
	}
	c.guests[vmid] = g.copy()
}

// Drop deletes a guest as if somebody had done it by hand.
func (c *Cluster) Drop(vmid int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.remember()
	delete(c.guests, vmid)
	delete(c.fire.guests, vmid)
}

// Guest returns a guest, or nil.
func (c *Cluster) Guest(vmid int) *Guest {
	c.mu.Lock()
	defer c.mu.Unlock()
	if g := c.guests[vmid]; g != nil {
		return g.copy()
	}
	return nil
}

// Change changes a guest.
func (c *Cluster) Change(vmid int, f func(*Guest)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(c.guests[vmid])
}

// NameServers sets the name servers of all nodes, three at most. Proxmox gives them to
// a guest that sets none.
func (c *Cluster) NameServers(ips ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.servers = ips
}

// Shared lets all nodes reach the storage "disks".
func (c *Cluster) Shared() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.shared = true
}

// BackUp makes a backup of a guest at once, and returns its volume.
func (c *Cluster) BackUp(vmid int, storage string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.archived(vmid, storage, "")
	all := c.vaults[storage].Archives()
	return storage + ":" + all[len(all)-1].Name
}

// archived puts a backup of a guest, with its firewall, into a vault.
func (c *Cluster) archived(vmid int, storage, notes string) {
	g := c.guests[vmid]
	if g == nil {
		return
	}
	config := maps.Clone(g.Config)
	delete(config, "lock")
	c.vaults[storage].Add(Archive{Kind: g.Kind, VMID: vmid, Notes: notes, Time: time.Now().Unix(), Config: config, wall: c.fire.guests[vmid].copy()})
}

// Restart switches a guest off and on again.
func (c *Cluster) Restart(vmid int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.guests[vmid].boot()
}

// Numbers returns the numbers of all guests.
func (c *Cluster) Numbers() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(maps.Keys(c.guests))
}

// HA sets or returns the state of a guest under high availability.
func (c *Cluster) HA(sid string, state ...string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range state {
		c.ha[sid] = s
	}
	return c.ha[sid]
}

// Changes returns the calls other than GET since the last time, in their order.
func (c *Cluster) Changes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.calls
	c.calls = nil
	return out
}

func on(v any) bool { return v == 1 || v == "1" || v == true || v == 1.0 }

type refusal struct {
	status  int
	message string
}

func refuse(status int, format string, args ...any) refusal {
	return refusal{status, fmt.Sprintf(format, args...)}
}

func gone(node, kind string, vmid int) refusal {
	folder := map[string]string{"qemu": "qemu-server", "lxc": "lxc"}[kind]
	return refuse(500, "Configuration file 'nodes/%s/%s/%d.conf' does not exist", node, folder, vmid)
}

func (c *Cluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "PVEAPIToken="+Token {
		http.Error(w, "authentication failure", http.StatusUnauthorized)
		return
	}
	body, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(body))
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		form = asForm(body)
	}
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	if strings.HasSuffix(path, "/vncwebsocket") {
		c.screen(w, r)
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodDelete {
		form = r.URL.Query()
	}
	var trouble Trouble
	if c.Trouble != nil {
		if t := c.Trouble(r.Method, path, form); t != nil {
			trouble = *t
		}
	}
	if trouble.Away {
		panic(http.ErrAbortHandler)
	}
	var answer any
	if trouble.Status != 0 {
		answer = refusal{trouble.Status, trouble.Message}
	} else if r.Method != http.MethodGet && c.lost() {
		answer = refuse(500, "cluster not ready - no quorum?")
	} else {
		c.mu.Lock()
		c.remember()
		if r.Method != http.MethodGet {
			line := r.Method + " " + path
			if len(form) > 0 {
				line += " " + form.Encode()
			}
			c.calls = append(c.calls, line)
		}
		answer = c.do(r.Method, strings.Split(strings.Trim(path, "/"), "/"), form, trouble)
		c.mu.Unlock()
		if _, no := answer.(refusal); !no && r.Method != http.MethodGet && c.Changed != nil {
			c.Changed(r.Method + " " + path + " " + form.Encode())
		}
	}
	if trouble.Lost {
		panic(http.ErrAbortHandler)
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	if no, ok := answer.(refusal); ok {
		w.WriteHeader(no.status)
		_ = json.NewEncoder(w).Encode(obj{"data": nil, "message": no.message})
		return
	}
	if t, ok := answer.(total); ok {
		_ = json.NewEncoder(w).Encode(obj{"data": t.rows, "total": t.n})
		return
	}
	if n, ok := answer.(changed); ok {
		out := obj{"data": n.rows}
		if n.text != "" {
			out["changes"] = n.text
		}
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	_ = json.NewEncoder(w).Encode(obj{"data": answer})
}

// asForm reads the fields of a JSON object, which Proxmox takes as well.
func asForm(body []byte) url.Values {
	form, in := url.Values{}, map[string]any{}
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.UseNumber()
	_ = d.Decode(&in)
	for key, v := range in {
		switch v {
		case nil:
			continue
		case true:
			v = 1
		case false:
			v = 0
		}
		if list, several := v.([]any); several {
			for _, one := range list {
				form.Add(key, fmt.Sprint(one))
			}
			continue
		}
		form.Set(key, fmt.Sprint(v))
	}
	return form
}

// task starts a task that does something. It ends at once unless there is
// trouble.
func (c *Cluster) task(node, kind string, vmid int, trouble Trouble, do func(), undo func()) string {
	c.made++
	id := fmt.Sprintf("UPID:%s:%08X:%08X:%08X:%s:%d:root@pam!lab:", node, c.made, c.made, time.Now().Unix(), kind, vmid)
	t := obj{"upid": id, "node": node, "type": kind, "id": strconv.Itoa(vmid), "user": "root@pam!lab", "starttime": time.Now().Unix(), "status": "running"}
	c.tasks[id] = t
	end := func() {
		t["status"], t["exitstatus"], t["endtime"] = "stopped", "OK", time.Now().Unix()
		if trouble.Exit != "" {
			t["exitstatus"] = trouble.Exit
		}
		if trouble.Exit == "" || strings.HasPrefix(trouble.Exit, "WARNINGS") {
			do()
		} else if undo != nil {
			undo()
		}
	}
	if trouble.Until == nil {
		end()
		return id
	}
	go func() {
		<-trouble.Until
		c.mu.Lock()
		defer c.mu.Unlock()
		end()
	}()
	return id
}

func (c *Cluster) resources(kind string) []any {
	out := []any{}
	for _, id := range slices.Sorted(maps.Keys(c.guests)) {
		g := c.guests[id]
		if g.Hidden {
			continue
		}
		cpus, memory, disk := g.size()
		row := obj{"id": g.Kind + "/" + strconv.Itoa(id), "type": g.Kind, "vmid": id, "node": g.Node, "status": g.Status, "name": g.name(), "maxmem": memory, "maxcpu": cpus, "maxdisk": disk, "uptime": g.uptime(), "template": 0}
		if held := g.Config["lock"]; held != nil {
			row["lock"] = held
		}
		if g.Status == "running" {
			row["mem"] = 1 << 29
		}
		if c.down[g.Node] {
			row["status"] = "unknown"
		}
		if on(g.Config["template"]) {
			row["template"] = 1
		}
		if tags := g.Config["tags"]; tags != nil {
			row["tags"] = tags
		}
		if in := c.poolOf(id, g); in != "" {
			row["pool"] = in
		}
		out = append(out, row)
	}
	if kind == "vm" {
		return out
	}
	for _, n := range c.nodes {
		state := "online"
		if c.down[n] {
			state = "offline"
		}
		out = append(out, obj{"id": "node/" + n, "type": "node", "node": n, "status": state, "maxcpu": 16, "maxmem": 64 << 30, "cpu": 0.1, "mem": 16 << 30, "uptime": 864000})
		for _, s := range c.stores() {
			out = append(out, obj{"id": "storage/" + n + "/" + s["storage"].(string), "type": "storage", "node": n, "storage": s["storage"], "status": "available", "plugintype": s["type"], "content": s["content"], "shared": s["shared"], "disk": 1 << 30, "maxdisk": 100 << 30})
		}
	}
	return out
}

func (g *Guest) name() string {
	key := map[string]string{"qemu": "name", "lxc": "hostname"}[g.Kind]
	name, _ := g.Config[key].(string)
	return name
}

func (c *Cluster) stores() []obj {
	shared := 0
	if c.shared {
		shared = 1
	}
	out := []obj{{"storage": "disks", "type": "lvmthin", "content": "images,rootdir", "shared": shared, "active": 1, "enabled": 1, "avail": 90 << 30, "total": 100 << 30, "used": 10 << 30}}
	for _, name := range slices.Sorted(maps.Keys(c.vaults)) {
		s := obj{"storage": name, "type": "nfs", "content": "backup", "shared": 1, "server": "10.0.0.9", "export": "/vault", "active": 1, "enabled": 1, "avail": 90 << 30, "total": 100 << 30, "used": 10 << 30}
		if v := c.vaults[name]; v != nil && v.datastore != "" {
			s["type"], s["server"], s["datastore"], s["namespace"] = "pbs", "127.0.0.1", v.datastore, v.namespace
			delete(s, "export")
		}
		out = append(out, s)
	}
	for _, name := range slices.Sorted(maps.Keys(c.files)) {
		if c.added(name) == nil {
			out = append(out, obj{"storage": name, "type": "dir", "content": "iso,import,vztmpl", "path": "/files", "shared": 0, "active": 1, "enabled": 1, "avail": 90 << 30, "total": 100 << 30, "used": 10 << 30})
		}
	}
	return append(out, c.more...)
}

func (c *Cluster) do(method string, path []string, form url.Values, trouble Trouble) any {
	at := func(i int) string {
		if i < len(path) {
			return path[i]
		}
		return ""
	}
	switch at(0) {
	case "pools":
		return c.pool(method, path[1:], form)
	case "access":
		return c.access(method, path[1:], form)
	case "version":
		return obj{"version": "9.1.2", "release": "9.1", "repoid": "0123456789abcdef"}
	case "storage":
		if at(1) == "" {
			return c.stores()
		}
		for _, s := range c.stores() {
			if s["storage"] == at(1) {
				return s
			}
		}
		return refuse(500, "storage '%s' does not exist", at(1))
	case "cluster":
		if at(1) == "sdn" {
			return c.network(method, path[2:], form, trouble)
		}
		return c.cluster(method, path, form)
	case "nodes":
		if at(1) == "" {
			out := []any{}
			for _, n := range c.nodes {
				state := "online"
				if c.down[n] {
					state = "offline"
				}
				out = append(out, obj{"node": n, "id": "node/" + n, "type": "node", "status": state, "cpu": 0.1, "maxcpu": 16, "mem": 16 << 30, "maxmem": 64 << 30, "uptime": 864000})
			}
			return out
		}
		if !slices.Contains(c.nodes, at(1)) {
			return refuse(500, "no such cluster node '%s'", at(1))
		}
		if c.down[at(1)] {
			return refuse(595, "No route to host")
		}
		return c.node(method, at(1), path[2:], form, trouble)
	}
	return refuse(501, "Method '%s /%s' not implemented", method, strings.Join(path, "/"))
}

func (c *Cluster) cluster(method string, path []string, form url.Values) any {
	if len(path) > 2 && path[1] == "firewall" {
		return c.firewall(method, path[2:], form)
	}
	switch call := method + " " + strings.Join(path[1:], "/"); {
	case call == "GET resources":
		return c.resources(form.Get("type"))
	case call == "GET status":
		number := map[bool]int{true: 1}
		out := []any{obj{"type": "cluster", "id": "cluster", "name": "lab", "nodes": len(c.nodes), "quorate": number[!c.split], "version": 3}}
		for i, n := range c.nodes {
			out = append(out, obj{"type": "node", "id": "node/" + n, "name": n, "nodeid": i + 1, "ip": "127.0.0.1", "online": number[!c.down[n]], "local": 1})
		}
		return out
	case call == "GET nextid":
		return c.nextID(form)
	case call == "GET tasks":
		return c.log(func(obj) bool { return true })
	case path[1] == "backup":
		return c.backupJobs(method, path[2:], form)
	case call == "GET replication":
		return []any{}
	case call == "GET ha/resources":
		out := []any{}
		for _, sid := range slices.Sorted(maps.Keys(c.ha)) {
			out = append(out, obj{"sid": sid, "state": c.ha[sid], "type": strings.Split(sid, ":")[0]})
		}
		return out
	case call == "POST ha/resources":
		sid := form.Get("sid")
		c.ha[sid] = form.Get("state")
		vmid, _ := strconv.Atoi(sid[strings.Index(sid, ":")+1:])
		if g := c.guests[vmid]; g != nil && c.ha[sid] == "started" && g.Status != "running" {
			g.boot()
		}
		return nil
	case len(path) == 4 && path[1] == "ha" && path[2] == "resources":
		state, there := c.ha[path[3]]
		switch {
		case !there:
			return refuse(500, "no such resource '%s'", path[3])
		case method == "PUT":
			c.ha[path[3]] = form.Get("state")
			return nil
		}
		return obj{"sid": path[3], "state": state}
	}
	return refuse(501, "Method '%s /%s' not implemented", method, strings.Join(path, "/"))
}

func (c *Cluster) node(method, node string, path []string, form url.Values, trouble Trouble) any {
	call := method + " " + strings.Join(path, "/")
	switch {
	case call == "GET firewall/log":
		return c.fire.log(node, form)
	case len(path) > 3 && (path[0] == "qemu" || path[0] == "lxc") && path[2] == "firewall":
		// Proxmox reads the file of the number, on every node, and does not look
		// whether there is such a guest.
		vmid, _ := strconv.Atoi(path[1])
		return c.guestWall(method, vmid, path[3:], form)
	case call == "GET status":
		return obj{"memory": obj{"total": 64 << 30, "used": 16 << 30, "free": 48 << 30, "available": 48 << 30}, "cpuinfo": obj{"cpus": 16}, "uptime": 864000}
	case len(path) > 0 && path[0] == "network":
		return c.interfaces(method, node, path[1:], form, trouble)
	case call == "GET dns":
		out := obj{"search": "lab.test"}
		for i, ip := range c.servers {
			out["dns"+strconv.Itoa(i+1)] = ip
		}
		return out
	case call == "GET storage":
		out := []any{}
		for _, s := range c.stores() {
			if want := form.Get("content"); at(s, node) && (want == "" || slices.Contains(strings.Split(s["content"].(string), ","), want)) {
				out = append(out, s)
			}
		}
		return out
	case call == "GET tasks":
		since, _ := strconv.ParseInt(form.Get("since"), 10, 64)
		return c.log(func(t obj) bool {
			// Without a source, Proxmox lists only what has ended.
			return (t["endtime"] != nil || form.Get("source") == "all" || form.Get("source") == "active") && t["node"] == node &&
				(form.Get("typefilter") == "" || t["type"] == form.Get("typefilter")) && (form.Get("vmid") == "" || t["id"] == form.Get("vmid")) && t["starttime"].(int64) >= since
		})
	case len(path) == 3 && path[0] == "tasks" && path[2] == "status":
		if t := c.tasks[path[1]]; t != nil {
			return maps.Clone(t)
		}
		return refuse(500, "no such task")
	case len(path) == 3 && path[0] == "tasks" && path[2] == "log":
		return []any{obj{"n": 1, "t": cmp.Or(c.logs[path[1]], "no content")}}
	case call == "POST vzdump":
		return c.backUp(node, form, trouble)
	case call == "GET vzdump/extractconfig":
		a, _ := c.archive(form.Get("volume"))
		if a == nil {
			return refuse(500, "volume '%s' does not exist", form.Get("volume"))
		}
		var out strings.Builder
		for _, key := range slices.Sorted(maps.Keys(a.Config)) {
			if key != "description" {
				_, _ = fmt.Fprintf(&out, "%s: %v\n", key, a.Config[key])
			}
		}
		return out.String()
	case len(path) == 3 && method == "POST" && path[0] == "storage" && path[2] == "download-url":
		return c.fetch(node, path[1], form, trouble)
	case len(path) == 3 && method == "GET" && path[0] == "storage" && path[2] == "content" && c.files[path[1]] != nil:
		return c.kept(path[1], form.Get("content"))
	case method == "GET" && len(path) > 3 && path[0] == "storage" && path[2] == "content" && c.vaults[path[1]] == nil:
		return obj{"size": 3 << 30, "used": 3 << 30, "format": "raw"} // a disk that was taken off, whose line has no size
	case len(path) >= 3 && path[0] == "storage" && path[2] == "content":
		return c.content(method, path[1], strings.Join(path[3:], "/"), form)
	case call == "POST qemu", call == "POST lxc":
		return c.restore(node, path[0], form, trouble)
	case len(path) >= 2 && (path[0] == "qemu" || path[0] == "lxc"):
		vmid, _ := strconv.Atoi(path[1])
		g := c.guests[vmid]
		if g == nil || g.Kind != path[0] || g.Node != node {
			return gone(node, path[0], vmid)
		}
		return c.guest(method, strings.Join(path[2:], "/"), vmid, g, form, trouble)
	}
	return refuse(501, "Method '%s /nodes/%s/%s' not implemented", method, node, strings.Join(path, "/"))
}

func (c *Cluster) archive(volume string) (*Archive, *Vault) {
	store, name, _ := strings.Cut(volume, ":")
	v := c.vaults[store]
	if v == nil {
		return nil, nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, a := range v.archives {
		if a.Name == name {
			return a, v
		}
	}
	return nil, v
}

func (c *Cluster) content(method, store, name string, form url.Values) any {
	v := c.vaults[store]
	if v == nil {
		return []any{}
	}
	if method == "DELETE" {
		a, _ := c.archive(store + ":" + strings.TrimPrefix(name, store+":"))
		if a == nil {
			return refuse(500, "volume does not exist")
		}
		v.mu.Lock()
		defer v.mu.Unlock()
		v.archives = slices.DeleteFunc(v.archives, func(b *Archive) bool { return a == b })
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	out := []any{}
	for _, a := range v.archives {
		if want := form.Get("vmid"); want == "" || want == strconv.Itoa(a.VMID) {
			first, _, _ := strings.Cut(a.Notes, "\n")
			out = append(out, obj{"volid": store + ":" + a.Name, "content": "backup", "vmid": a.VMID, "subtype": a.Kind, "ctime": a.Time, "size": 3 << 30, "format": "vma.zst", "notes": first})
		}
	}
	return out
}

func (c *Cluster) backUp(node string, form url.Values, trouble Trouble) any {
	all := strings.Split(form.Get("vmid"), ",")
	vmid, _ := strconv.Atoi(all[0])
	if len(all) > 1 {
		vmid = 0
	}
	storage := form.Get("storage")
	if c.vaults[storage] == nil {
		return refuse(500, "could not get storage information for '%s'", storage)
	}
	return c.task(node, "vzdump", vmid, trouble, func() {
		for _, id := range all {
			n, _ := strconv.Atoi(id)
			if g := c.guests[n]; g != nil {
				c.archived(n, storage, strings.ReplaceAll(form.Get("notes-template"), "{{guestname}}", g.name()))
			}
		}
	}, nil)
}

var drives = []string{"scsi", "sata", "virtio", "ide", "rootfs", "mp"}

func (c *Cluster) restore(node, kind string, form url.Values, trouble Trouble) any {
	vmid, _ := strconv.Atoi(form.Get("vmid"))
	name := form.Get("archive")
	if kind == "lxc" {
		name = form.Get("ostemplate")
	}
	switch {
	case kind == "qemu" && name == "", kind == "lxc" && form.Get("restore") != "1":
		return c.create(node, kind, vmid, form, trouble)
	case name == "":
		return refuse(400, "ostemplate: property is missing and it is not optional")
	}
	replaces := on(form.Get("force"))
	if replaces && !c.Replaces {
		c.tb.Errorf("a restore over an existing guest was asked for")
	}
	old := c.guests[vmid]
	if g := old; g != nil && (!replaces || g.Status == "running" || g.Config["lock"] != nil) {
		if replaces {
			return refuse(500, "unable to restore VM %d - vm is running", vmid)
		}
		return taken("restore", vmid, g)
	}
	if why := c.retired(vmid); old == nil && why != "" {
		return refuse(500, "unable to restore VM %d - %s", vmid, why)
	}
	a, _ := c.archive(name)
	if a == nil || a.Kind != kind {
		return refuse(500, "volume '%s' does not exist", name)
	}
	if no := c.noPool(form.Get("pool")); no != nil {
		return no
	}
	g := &Guest{Kind: kind, Node: node, Status: "stopped", Pool: form.Get("pool"), Config: obj{"lock": "create", "memory": 128, "digest": "x"}}
	c.guests[vmid] = g
	config := maps.Clone(a.Config)
	return c.task(node, map[string]string{"qemu": "qmrestore", "lxc": "vzrestore"}[kind], vmid, trouble, func() {
		if g.Config = config; a.wall != nil {
			c.fire.put(vmid, a.wall.copy())
		}
		if on(form.Get("unique")) {
			renew(kind, config)
		}
		disk := 0
		for _, key := range slices.Sorted(maps.Keys(config)) {
			line, _ := config[key].(string)
			bus := strings.TrimRight(key, "0123456789")
			if slices.Contains(drives, bus) && !strings.Contains(line, "media=cdrom") && !strings.HasPrefix(line, "/") {
				_, rest, _ := strings.Cut(line, ",")
				was, _, _ := strings.Cut(line, ":")
				config[key] = fmt.Sprintf("%s:vm-%d-disk-%d,%s", cmp.Or(form.Get("storage"), was), vmid, disk, rest)
				disk++
			}
		}
		for key := range form {
			if !slices.Contains(notConfig, key) {
				config[key] = form.Get(key)
			}
		}
		if on(form.Get("start")) {
			g.boot()
		}
	}, func() {
		if delete(c.guests, vmid); old != nil {
			c.guests[vmid] = old
		}
	})
}

func (c *Cluster) guest(method, path string, vmid int, g *Guest, form url.Values, trouble Trouble) any {
	still := func(kind string, do func()) any { return c.task(g.Node, kind, vmid, trouble, do, nil) }
	prefix := map[string]string{"qemu": "qm", "lxc": "vz"}[g.Kind]
	if answer, known := c.machine(method, path, vmid, g, form, still); known {
		return answer
	}
	if answer, known := c.agent(method, path, vmid, g, form); known {
		return answer
	}
	switch method + " " + path {
	case "GET config":
		if g.Hidden {
			return refuse(403, "Permission check failed (/vms/%d, VM.Audit)", vmid)
		}
		config := maps.Clone(g.Config)
		if on(form.Get("current")) {
			config = maps.Clone(g.now())
		}
		delete(config, addressKey)
		if text, ok := config["description"].(string); ok {
			config["description"] = strings.TrimRight(text, "\n") + "\n"
		}
		if config["digest"] == nil {
			config["digest"] = g.digest()
		}
		return config
	case "PUT config", "POST config":
		if seen := form.Get("digest"); seen != "" && g.Config["digest"] == nil && seen != g.digest() {
			return refuse(500, "detected modified configuration - file changed by other user? Try again.")
		}
		form.Del("digest")
		cards, had := obj{}, obj{}
		for _, key := range slices.Concat(slices.Collect(maps.Keys(form)), strings.Split(form.Get("delete"), ",")) {
			if isCard(key) {
				cards[key], had[key] = form.Get(key), g.Config[key]
			}
		}
		if no := c.mayPlug(had, cards); no != nil {
			return no
		}
		if method == "POST" && (trouble.Until != nil || trouble.Exit != "") {
			// Then it is a task, and Proxmox answers without one only when that ends soon.
			return still(prefix+"config", func() { c.guest("PUT", path, vmid, g, form, Trouble{}) })
		}
		if g.Status != "running" {
			g.settle()
		}
		if g.Fixed && g.Status == "running" && g.runs == nil {
			g.runs = maps.Clone(g.Config)
		}
		g.plug(vmid, form)
		for key := range form {
			if key != "delete" && key != "background_delay" {
				if g.Config[key] = form.Get(key); isCard(key) {
					g.Config[key] = withMAC(g.Kind, form.Get(key))
				}
			}
		}
		for key := range strings.SplitSeq(form.Get("delete"), ",") {
			delete(g.Config, key)
		}
		g.follow()
		return nil
	case "GET status/current":
		return g.status(vmid)
	case "GET migrate": // nothing ties it to its node
		return obj{"running": g.status(vmid)["status"] == "running", "local_resources": []any{}, "local_disks": []any{}}
	case "POST status/start":
		if g.Config["lock"] != nil {
			return refuse(500, "VM is locked (%v)", g.Config["lock"])
		}
		return still(prefix+"start", g.boot)
	case "POST status/stop":
		return still(prefix+"stop", func() { g.Status = "stopped" })
	case "POST status/shutdown":
		if g.Stubborn {
			trouble.Exit = "VM quit/powerdown failed - got timeout"
		}
		return still(prefix+"shutdown", func() { g.Status = "stopped" })
	case "GET agent/network-get-interfaces", "GET interfaces":
		cards, _ := g.Config[addressKey].([]any)
		if g.Status != "running" || g.Silent {
			return refuse(500, "QEMU guest agent is not running")
		}
		if g.Kind == "qemu" {
			return obj{"result": cards}
		}
		return cards
	case "POST agent/ping":
		if g.Status != "running" || g.Silent || !strings.HasPrefix(fmt.Sprint(g.Config["agent"]), "1") && !strings.Contains(fmt.Sprint(g.Config["agent"]), "enabled=1") {
			return refuse(500, "QEMU guest agent is not running")
		}
		return obj{"result": obj{}}
	case "POST clone":
		to, _ := strconv.Atoi(form.Get("newid"))
		if there := c.guests[to]; there != nil {
			return refuse(500, "unable to create VM %d: config file already exists", to)
		}
		if why := c.retired(to); why != "" {
			return refuse(500, "unable to create VM %d: %s", to, why)
		}
		if g.Status == "running" && g.Kind == "lxc" {
			return refuse(500, "Full clone of a running container is only possible from a snapshot")
		}
		if no := c.noPool(form.Get("pool")); no != nil {
			return no
		}
		onto, store := cmp.Or(form.Get("target"), g.Node), form.Get("storage")
		if no := c.reaches(onto, store, g); no != nil {
			return no
		}
		if no := c.mayPlug(g.Config); no != nil {
			return no
		}
		n := &Guest{Kind: g.Kind, Node: onto, Status: "stopped", Pool: form.Get("pool"), Config: obj{"lock": "clone"}, Silent: g.Silent, Dies: g.Dies, Inside: g.Inside.copy()}
		c.guests[to] = n
		return c.task(g.Node, prefix+"clone", vmid, trouble, func() {
			n.Config = maps.Clone(g.Config)
			delete(n.Config, "template")
			renew(g.Kind, n.Config)
			c.fire.put(to, c.fire.guests[vmid].copy())
			if store != "" || onto != g.Node {
				copyDisks(n.Config, to, store)
			}
			for key := range form {
				if !slices.Contains([]string{"newid", "full", "pool", "target", "storage"}, key) {
					n.Config[key] = form.Get(key)
				}
			}
		}, func() { delete(c.guests, to) })
	case "DELETE ":
		if form.Get("purge") != "" && !c.Purges || form.Get("destroy-unreferenced-disks") != "" {
			c.tb.Errorf("a deletion asks for more than the machine itself: %v", form)
		}
		sid := map[string]string{"qemu": "vm:", "lxc": "ct:"}[g.Kind] + strconv.Itoa(vmid)
		switch {
		case g.Status == "running":
			return refuse(500, "VM %d is running - destroy failed", vmid)
		case g.Config["lock"] != nil:
			return refuse(500, "VM is locked (%v)", g.Config["lock"])
		case on(g.Config["protection"]):
			return refuse(500, "can't remove VM %d - protection mode enabled", vmid)
		case c.ha[sid] != "":
			return refuse(500, "unable to remove VM %d - used in HA resources and purge parameter not set.", vmid)
		}
		return still(prefix+"destroy", func() { delete(c.guests, vmid); delete(c.fire.guests, vmid) })
	}
	return refuse(501, "Method '%s %s' not implemented", method, path)
}

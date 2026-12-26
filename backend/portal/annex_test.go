package portal_test

import (
	"bytes"
	"crypto/tls"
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
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

type obj = map[string]any

// annex stands in front of a cluster of package lab, for what that cluster does not
// know: in which pools the guests are, the storages for backups, the backup jobs and
// the list of tasks. For networks it only answers what the cluster refuses as not
// implemented.
type annex struct {
	of   *lab.Cluster
	node string

	mu    sync.Mutex
	pools map[int]string
	net   map[string][]obj // zones and vnets
	jobs  []obj
	tasks []obj
	logs  map[string]string // the first line of a task
	calls []string          // the changes it took
	fault map[string]string // what a call is refused with
}

// furnish puts an annex in front of each cluster, where every guest is in the pool of
// its virtual datacenter.
func furnish(s *portaltest.Stage) (near, far *annex) {
	s.Helper()
	s.Lab.Drop(102)
	for i, c := range []*lab.Cluster{s.Lab, s.Lab, s.Lab, s.Far} {
		c.Change([]int{100, 101, 200, 110}[i], func(g *lab.Guest) { g.Config["net0"] = "virtio=BC:24:11:00:00:0A,bridge=vmbr0" })
	}
	near = &annex{of: s.Lab, node: "pve1", pools: map[int]string{100: portaltest.Production, 101: portaltest.Production, 200: portaltest.Beta}}
	far = &annex{of: s.Far, node: "far1", pools: map[int]string{110: portaltest.Staging}}
	for id, a := range map[string]*annex{"lab": near, "far": far, "racks": {of: s.Racks, node: "rack1"}} {
		a.net, a.logs, a.fault = map[string][]obj{}, map[string]string{}, map[string]string{}
		web := httptest.NewTLSServer(a)
		s.Cleanup(web.Close)
		s.Exec(`UPDATE "Connection" SET "baseUrl" = '` + web.URL + `' WHERE id = '` + id + `'`)
		// The zones of the virtual datacenters, and what is made by hand.
		for _, zone := range []string{"zprod", "zbeta", "zstag"} {
			a.ask("POST", "/cluster/sdn/zones", url.Values{"zone": {zone}, "type": {"vxlan"}, "peers": {"10.0.0.2"}})
		}
		a.ask("PUT", "/cluster/sdn", nil)
		a.taken()
	}
	return near, far
}

// taken returns the changes since the last time.
func (a *annex) taken() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.calls
	a.calls = nil
	return out
}

// refuse lets a call fail, and works again with an empty text.
func (a *annex) refuse(call, text string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fault[call] = text; text == "" {
		delete(a.fault, call)
	}
}

// ran writes down a task that has ended, or one that runs when status is empty. For a
// backup, command is the first line of its log.
func (a *annex) ran(kind string, vmid int, ago, took time.Duration, status, command string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	start := time.Now().Add(-ago).Unix()
	upid := fmt.Sprintf("UPID:%s:%08X:%08X:%08X:%s:%d:root@pam!lab:", a.node, len(a.tasks)+1, 7, start, kind, vmid)
	t := obj{"upid": upid, "node": a.node, "type": kind, "id": strconv.Itoa(vmid), "user": "root@pam!lab", "starttime": start}
	if status != "" {
		t["status"], t["endtime"] = status, start+int64(took.Seconds())
	}
	a.tasks = append(a.tasks, t)
	if command != "" {
		a.logs[upid] = "INFO: starting new backup job: " + command
	}
	return upid
}

func (a *annex) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	form, _ := url.ParseQuery(string(body))
	if r.Method == "GET" || r.Method == "DELETE" {
		form = r.URL.Query()
	}
	a.mu.Lock()
	text := a.fault[r.Method+" "+path]
	if r.Method != "GET" && text == "" {
		a.calls = append(a.calls, strings.TrimSpace(r.Method+" "+path+" "+form.Encode()))
	}
	a.mu.Unlock()
	if text != "" {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(obj{"data": nil, "message": text})
		return
	}
	if data, known := a.own(r.Method, path, form); known {
		_ = json.NewEncoder(w).Encode(obj{"data": data})
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	status, answer := a.pass(r)
	if status == http.StatusNotImplemented {
		if data, known := a.network(r.Method, path, form); known {
			_ = json.NewEncoder(w).Encode(obj{"data": data})
			return
		}
	}
	if path == "/cluster/resources" {
		for _, row := range answer["data"].([]any) {
			row := row.(obj)
			if id, isGuest := row["vmid"].(float64); isGuest && a.pools[int(id)] != "" {
				row["pool"] = a.pools[int(id)]
			}
		}
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(answer)
}

var client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // its own servers

// pass asks the cluster.
func (a *annex) pass(r *http.Request) (int, obj) {
	to, _ := http.NewRequestWithContext(r.Context(), r.Method, a.of.URL+r.URL.RequestURI(), r.Body)
	to.Header = r.Header.Clone()
	res, err := client.Do(to)
	if err != nil {
		return http.StatusBadGateway, obj{"message": err.Error()}
	}
	defer res.Body.Close()
	answer := obj{}
	_ = json.NewDecoder(res.Body).Decode(&answer)
	return res.StatusCode, answer
}

// ask makes a call as somebody who is signed in to the cluster.
func (a *annex) ask(method, path string, form url.Values) {
	r := httptest.NewRequest(method, "/api2/json"+path, strings.NewReader(form.Encode()))
	r.Header.Set("Authorization", "PVEAPIToken="+lab.Token)
	a.ServeHTTP(httptest.NewRecorder(), r)
}

func (a *annex) own(method, path string, form url.Values) (any, bool) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case parts[0] == "pools" && len(parts) == 2:
		members := []any{}
		for _, id := range slices.Sorted(maps.Keys(a.pools)) {
			if g := a.of.Guest(id); g != nil && a.pools[id] == parts[1] {
				members = append(members, obj{"type": g.Kind, "vmid": id, "node": g.Node, "status": g.Status})
			}
		}
		return obj{"poolid": parts[1], "members": members}, true
	case path == "/storage", len(parts) == 3 && parts[0] == "nodes" && parts[2] == "storage":
		return []any{obj{"storage": "disks", "type": "lvmthin", "content": "images,rootdir", "active": 1, "enabled": 1},
			obj{"storage": "vault", "type": "nfs", "content": "backup", "shared": 1, "active": 1, "enabled": 1, "avail": 90 << 30, "total": 100 << 30, "used": 10 << 30}}, true
	case method == "POST" && len(parts) == 3 && parts[2] == "vzdump":
		return a.ran("vzdump", 0, 0, 0, "", ""), true
	case strings.HasPrefix(path, "/cluster/backup"):
		return a.backupJobs(method, parts[2:], form), true
	case path == "/cluster/tasks", len(parts) == 3 && parts[0] == "nodes" && parts[2] == "tasks":
		a.mu.Lock()
		defer a.mu.Unlock()
		out, since := []obj{}, int64(0)
		_, _ = fmt.Sscan(form.Get("since"), &since)
		for _, t := range a.tasks {
			if kind := form.Get("typefilter"); (kind == "" || kind == t["type"]) && t["starttime"].(int64) >= since {
				out = append(out, t)
			}
		}
		return out, true
	case len(parts) == 5 && parts[2] == "tasks" && parts[4] == "log":
		a.mu.Lock()
		defer a.mu.Unlock()
		return []any{obj{"n": 1, "t": a.logs[parts[3]]}}, true
	}
	return nil, false
}

func (a *annex) backupJobs(method string, path []string, form url.Values) any {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(path) == 0 && method == "GET" {
		return append([]obj{}, a.jobs...)
	}
	set := func(j obj) {
		for name := range form {
			if j[name] = form.Get(name); name == "enabled" || name == "all" {
				j[name], _ = strconv.Atoi(form.Get(name))
			}
		}
		for _, name := range form["delete"] {
			delete(j, name)
		}
		delete(j, "delete")
	}
	if len(path) == 0 {
		j := obj{"id": fmt.Sprintf("backup-%d", len(a.jobs)+1), "type": "vzdump", "next-run": time.Now().Add(5 * time.Hour).Unix()}
		set(j)
		a.jobs = append(a.jobs, j)
		return nil
	}
	i := slices.IndexFunc(a.jobs, func(j obj) bool { return j["id"] == path[0] })
	switch {
	case i < 0:
		return nil
	case method == "GET":
		return maps.Clone(a.jobs[i])
	case method == "PUT":
		set(a.jobs[i])
	case method == "DELETE":
		a.jobs = slices.Delete(a.jobs, i, i+1)
	}
	return nil
}

// network keeps zones and networks, which count at once.
func (a *annex) network(method, path string, form url.Values) (any, bool) {
	below, ok := strings.CutPrefix(path, "/cluster/sdn")
	if !ok {
		return nil, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	parts := strings.Split(strings.Trim(below, "/"), "/")
	key := strings.TrimSuffix(parts[0], "s")
	switch {
	case parts[0] != "" && method == "GET" && len(parts) == 1:
		return append([]obj{}, a.net[parts[0]]...), true
	case parts[0] != "" && method == "POST":
		row := obj{}
		for name := range form {
			row[name] = form.Get(name)
		}
		a.net[parts[0]] = append(a.net[parts[0]], row)
	case method == "DELETE":
		a.net[parts[0]] = slices.DeleteFunc(a.net[parts[0]], func(row obj) bool { return row[key] == parts[1] })
	case method == "GET":
		return []any{}, true
	}
	return nil, true
}

// strongbox is a Backup Server with one datastore. Its backups are by namespace.
type strongbox struct {
	mu      sync.Mutex
	backups map[string][]obj
	fault   string // what a deletion is refused with
}

// back puts a backup into it, made some time ago.
func (b *strongbox) back(namespace, kind, id, name string, ago time.Duration, more obj) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	at := time.Now().Add(-ago).Unix()
	row := obj{"backup-type": kind, "backup-id": id, "backup-time": at, "size": 3 << 30, "comment": name, "owner": "root@pam", "files": []any{obj{"filename": "drive-scsi0.img.fidx", "size": 3 << 30}}}
	maps.Copy(row, more)
	b.backups[namespace] = append(b.backups[namespace], row)
	return fmt.Sprintf("main/%s/%s/%s/%d", namespace, kind, id, at)
}

func (b *strongbox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var data any = []any{}
	q := r.URL.Query()
	in := b.backups[q.Get("ns")]
	switch path := strings.TrimPrefix(r.URL.Path, "/api2/json/admin/datastore"); {
	case r.Method == "DELETE" && b.fault != "":
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, b.fault)
		return
	case r.Method == "DELETE":
		b.backups[q.Get("ns")] = slices.DeleteFunc(in, func(row obj) bool {
			return row["backup-id"] == q.Get("backup-id") && fmt.Sprint(row["backup-time"]) == q.Get("backup-time")
		})
		data = nil
	case path == "":
		data = []any{obj{"store": "main"}}
	case path == "/main/namespace":
		all := []any{obj{"ns": ""}}
		for _, name := range slices.Sorted(maps.Keys(b.backups)) {
			all = append(all, obj{"ns": name})
		}
		data = all
	case path == "/main/snapshots":
		data = append([]obj{}, in...)
	}
	_ = json.NewEncoder(w).Encode(obj{"data": data})
}

// vaulted gives Production and Beta the storage "vault", and a namespace each on a
// Backup Server called "pbs". What they had before for backups goes.
func vaulted(s *portaltest.Stage) *strongbox {
	s.Helper()
	b := &strongbox{backups: map[string][]obj{}}
	web := httptest.NewTLSServer(b)
	s.Cleanup(web.Close)
	sealed, err := s.Kit.Keys.Encrypt("root@pam!lab:11111111-2222-3333-4444-555555555555")
	if err != nil {
		s.Fatal(err)
	}
	s.Exec(`DELETE FROM vdc_pbs_pve_storages`, `DELETE FROM vdc_pbs_namespaces`, `DELETE FROM vdc_storages WHERE storage_id <> 'disks'`,
		`INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('v1', 'production', 'vault'), ('v2', 'beta', 'vault')`,
		`INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('pbs', 'Vault', 'pbs', '`+web.URL+`', true, '`+sealed+`', now())`,
		`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('p', 'production', 'pbs', 'main', 'acme'), ('b', 'beta', 'pbs', 'main', 'beta')`)
	return b
}

// toText writes a value as a page does.
func toText(v any) string { return fmt.Sprint(v) }

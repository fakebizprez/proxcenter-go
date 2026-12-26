package updates

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held/heldtest"
)

type box struct {
	online, maintenance bool
	booted              time.Time
	packages            []pack
	kernel              bool // a new one waits
	upgrade             string
	osds                []int
}

type machine struct {
	name, kind, node string
	runs, ha         bool
	tied             bool // cannot leave
	mac, id          string
	arrives          string // the node a move brings it to
	hidden           bool   // from the connection
	home             string // where high availability brings it back to
}

// stage is a cluster that changes with what it is told, and writes that down.
type stage struct {
	t  *testing.T
	k  *api.Kit
	r  *runner
	mu sync.Mutex

	nodes  map[string]*box
	guests map[string]*machine
	noout  []string
	third  bool
	lone   bool // the third vote has no connection
	mute   bool // no node says which guests run on it
	log    []string
	// before is called before each change. A result other than nil is the answer.
	before func(what string) *trouble
	sick   string // the state of Ceph's groups
	safe   bool
	tasks  map[string]string
}

type trouble struct {
	exit string // of the task
	drop bool   // do it, and lose the answer
	err  error  // of a command
}

func newStage(t *testing.T) *stage {
	k := apitest.New(t)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	s := &stage{t: t, k: k, nodes: map[string]*box{}, tasks: map[string]string{}, safe: true, sick: "active+clean", guests: map[string]*machine{
		"100": {name: "web", kind: "qemu", node: "pve1", runs: true},
		"101": {name: "dns", kind: "lxc", node: "pve1", runs: true},
		"102": {name: "off", kind: "qemu", node: "pve1"},
		"103": {name: "db", kind: "qemu", node: "pve2", runs: true, ha: true},
	}}
	for i, name := range []string{"pve1", "pve2", "pve3"} {
		s.nodes[name] = &box{online: true, booted: time.Now().Add(-24 * time.Hour), packages: []pack{{"curl", "1", "2"}, {"pve-manager", "9.1.1", "9.1.4"}}, kernel: true, upgrade: "UNKNOWN", osds: []int{i}}
	}
	server := httptest.NewTLSServer(s)
	t.Cleanup(server.Close)
	sealed, err := k.Keys.Encrypt("root@pam!t=secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', $1, true, $2, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, server.URL, sealed); err != nil {
		t.Fatal(err)
	}
	s.fresh()
	return s
}

// fresh starts the server anew.
func (s *stage) fresh() {
	r := newRunner(s.k)
	r.pace = pace{look: 5 * time.Millisecond, task: time.Millisecond, touch: 50 * time.Millisecond, move: 5 * time.Second, away: 5 * time.Second, install: 5 * time.Second,
		silent: 400 * time.Millisecond, boot: 400 * time.Millisecond, osd: 400 * time.Millisecond, heal: 400 * time.Millisecond, shutdown: 400 * time.Millisecond}
	r.shell, r.cards = s.shell, func() []string { return []string{"", "bc:24:11:00:00:01"} }
	s.r = r
	s.t.Cleanup(func() { r.stop(); r.busy.Wait() })
}

func (s *stage) change(what string) *trouble {
	if s.before != nil {
		if no := s.before(what); no != nil {
			if no.drop {
				s.log = append(s.log, what)
			}
			return no
		}
	}
	s.log = append(s.log, what)
	return nil
}

var guestPath = regexp.MustCompile(`^/nodes/(\w+)/(qemu|lxc)/(\d+)/(\S+)$`)

func (s *stage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	node, rest := "", path
	if after, ok := strings.CutPrefix(path, "/nodes/"); ok {
		node, rest, _ = strings.Cut(after, "/")
		if n := s.nodes[node]; n == nil || !n.online {
			http.Error(w, "", 595)
			return
		}
	}
	reply := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": v}) }
	task := func(exit string) {
		id := fmt.Sprintf("UPID:%s:%08X:0:0:x:0:root@pam:", node, len(s.tasks))
		s.tasks[id] = exit
		reply(id)
	}
	if m := guestPath.FindStringSubmatch(path); m != nil {
		s.guest(w, r, m, reply, task)
		return
	}
	switch what := r.Method + " " + rest; {
	case what == "GET /cluster/resources":
		var out []any
		for _, name := range slices.Sorted(maps.Keys(s.nodes)) {
			n := s.nodes[name]
			row := map[string]any{"type": "node", "node": name, "status": "offline", "maxcpu": 8, "cpu": 0.1, "mem": 1 << 30, "maxmem": 64 << 30}
			if n.online {
				row["status"], row["uptime"] = "online", int(time.Since(n.booted).Seconds())+1
			}
			if n.maintenance {
				row["hastate"] = "maintenance"
			}
			out = append(out, row)
		}
		for _, id := range slices.Sorted(maps.Keys(s.guests)) {
			g := s.guests[id]
			if g.hidden {
				continue
			}
			row := map[string]any{"type": g.kind, "vmid": json.Number(id), "name": g.name, "node": g.node, "status": "stopped", "mem": 1 << 30, "maxcpu": 1}
			if g.runs {
				row["status"] = "running"
			}
			if g.ha {
				row["hastate"] = "started"
			}
			out = append(out, row)
		}
		reply(out)
	case what == "GET /cluster/status":
		out, up := []any{}, 0
		votes := len(s.nodes)
		for name, n := range s.nodes {
			on := 0
			if n.online {
				on = 1
				up++
			}
			out = append(out, map[string]any{"type": "node", "name": name, "online": on})
		}
		if s.third {
			votes++
			up++
		}
		quorate := 0
		if up*2 > votes {
			quorate = 1
		}
		reply(append(out, map[string]any{"type": "cluster", "quorate": quorate}))
	case what == "GET /cluster/ha/resources":
		out := []any{}
		for id, g := range s.guests {
			if g.ha {
				out = append(out, map[string]any{"sid": "vm:" + id})
			}
		}
		reply(out)
	case what == "GET /cluster/config/qdevice":
		if s.third || s.lone {
			reply(map[string]any{"State": map[bool]string{true: "Connected", false: "Disconnected"}[s.third]})
			return
		}
		reply(map[string]any{})
	case what == "GET /cluster/ceph/status":
		detail := []any{}
		for _, host := range s.noout {
			detail = append(detail, map[string]any{"message": "host " + host + " has flags noout"})
		}
		reply(map[string]any{"health": map[string]any{"status": "HEALTH_WARN", "checks": map[string]any{"OSD_FLAGS": map[string]any{"detail": detail}}}, "pgmap": map[string]any{"pgs_by_state": []any{map[string]any{"state_name": s.sick, "count": 33}}}})
	case what == "GET ceph/osd":
		var hosts []any
		for name, n := range s.nodes {
			var osds []any
			for _, id := range n.osds {
				osds = append(osds, map[string]any{"id": fmt.Sprint(id), "type": "osd", "status": map[bool]string{true: "up", false: "down"}[n.online]})
			}
			hosts = append(hosts, map[string]any{"id": "-3", "type": "host", "name": name, "children": osds})
		}
		if s.sick == "" {
			http.Error(w, `binary not installed: /usr/bin/ceph-mon`, 500)
			return
		}
		reply(map[string]any{"root": map[string]any{"children": []any{map[string]any{"id": "-1", "type": "root", "name": "default", "children": hosts}}}})
	case what == "GET version":
		version := "9.1.1"
		if len(s.nodes[node].packages) == 0 {
			version = "9.1.4"
		}
		reply(map[string]any{"version": version})
	case what == "GET status":
		reply(map[string]any{"uptime": int(time.Since(s.nodes[node].booted).Seconds()) + 1})
	case what == "POST apt/update":
		task("OK")
	case what == "GET apt/update":
		out := []any{}
		for _, p := range s.nodes[node].packages {
			out = append(out, map[string]any{"Package": p.Name, "OldVersion": p.Old, "Version": p.New})
		}
		reply(out)
	case strings.HasPrefix(what, "GET tasks/"):
		id := strings.TrimSuffix(strings.TrimPrefix(rest, "tasks/"), "/status")
		exit, known := s.tasks[id]
		if !known {
			s.t.Errorf("a task nobody started: %s", id)
		}
		reply(map[string]any{"status": "stopped", "exitstatus": exit})
	default:
		s.t.Errorf("%s %s", r.Method, path)
		http.Error(w, "", http.StatusNotImplemented)
	}
}

func (s *stage) guest(w http.ResponseWriter, r *http.Request, m []string, reply func(any), task func(string)) {
	node, id, what := m[1], m[3], m[4]
	g := s.guests[id]
	if g == nil || g.node != node || g.kind != m[2] {
		http.Error(w, "does not exist", http.StatusInternalServerError)
		return
	}
	if r.Method == http.MethodGet {
		switch what {
		case "migrate":
			tied := []any{}
			if g.tied {
				tied = append(tied, "hostpci0")
			}
			reply(map[string]any{"running": 1, "local_resources": tied, "local_disks": []any{}})
		case "config":
			config := map[string]any{"net0": "virtio=" + g.mac + ",bridge=vmbr0", "smbios1": cmp.Or(g.id, "uuid="+id), "name": g.name}
			if g.kind == "lxc" {
				config = map[string]any{"net0": "name=eth0,hwaddr=BC:24:11:00:01:" + id[1:], "hostname": g.name}
			}
			reply(config)
		default:
			s.t.Errorf("GET %s", what)
		}
		return
	}
	if err := r.ParseForm(); err != nil {
		s.t.Error(err)
	}
	text, do := "", func() {}
	switch what {
	case "migrate":
		to := r.PostForm.Get("target")
		text, do = "move "+g.name+" "+node+" "+to, func() { g.node = to }
		if live := r.PostForm.Get("online") == "1"; live != (g.kind == "qemu") || !live && r.PostForm.Get("restart") != "1" {
			s.t.Errorf("a move with %v", r.PostForm)
		}
	case "status/shutdown":
		text, do = "shut down "+g.name, func() { g.runs = false }
	case "status/start":
		text, do = "start "+g.name, func() { g.runs = true }
	default:
		s.t.Errorf("POST %s", what)
	}
	no := s.change(text)
	switch {
	case no == nil:
		do()
		task("OK")
	case no.drop:
		do()
		panic(http.ErrAbortHandler)
	default:
		task(no.exit)
	}
}

func (s *stage) shell(ctx context.Context, conn proxmox.Connection, node string, sure bool, command nodessh.Command) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.nodes[node]
	if !n.online {
		return "", errors.New("connection refused")
	}
	last := command.Line[strings.LastIndex(command.Line, " ")+1:]
	on := strings.Contains(command.Line, " set-group ") || strings.Contains(command.Line, " enable ")
	switch command.Op {
	case nodessh.OpTest:
		if !sure {
			s.t.Error("nobody looks whether it is the right machine")
		}
		return "ok", nil
	case nodessh.OpUpgradeStatus:
		return n.upgrade + "\n---SEPARATOR---\nline 1\nline 2\n---SEPARATOR---\n" + map[bool]string{true: "YES", false: "NO"}[n.kernel && len(n.packages) == 0] + "\n", nil
	case nodessh.OpUpgrade:
		if no := s.change("update " + node); no != nil {
			n.upgrade = "FAILED"
			return "", no.err
		}
		n.upgrade, n.packages = "COMPLETED", nil
	case nodessh.OpReboot:
		for id, g := range s.guests {
			if g.node == node && g.runs {
				s.t.Errorf("%s restarts under %s", node, id)
			}
		}
		if !sure {
			s.t.Error("nobody looks whether it is the right machine")
		}
		if no := s.change("restart " + node); no != nil {
			n.online = false
			return "", no.err
		}
		n.online, n.kernel, n.booted = false, false, time.Now()
		time.AfterFunc(20*time.Millisecond, func() { s.mu.Lock(); defer s.mu.Unlock(); n.online = true })
	case nodessh.OpGuests:
		if s.mute {
			return "", errors.New("systemctl: command not found")
		}
		out := "session-3.scope loaded active running Session 3 of User root\n"
		for id, g := range s.guests {
			if unit := map[string]string{"qemu": id + ".scope", "lxc": "pve-container@" + id + ".service"}[g.kind]; g.runs && (g.node == node || g.arrives == node) {
				out += unit + " loaded active running " + g.name + "\n"
			}
		}
		return out, nil
	case nodessh.OpCephOKToStop:
		return fmt.Sprintf(`noise {"ok_to_stop":%v,"osds":[%s]}`, s.safe, "0"), nil
	case nodessh.OpCephFlag:
		if no := s.change(map[bool]string{true: "noout ", false: "no noout "}[on] + last); no != nil {
			return "", no.err
		}
		s.noout = slices.DeleteFunc(s.noout, func(h string) bool { return h == last })
		if on {
			s.noout = append(s.noout, last)
		}
	case nodessh.OpMaintenance:
		if no := s.change(map[bool]string{true: "maintenance ", false: "no maintenance "}[on] + last); no != nil {
			return "", no.err
		}
		s.nodes[last].maintenance = on
		for _, g := range s.guests {
			if g.ha && on && g.node == last {
				g.home, g.node = last, map[string]string{"pve3": "pve1"}[last]
				if g.node == "" {
					g.node = "pve3"
				}
			} else if g.ha && !on && g.home == last {
				g.home, g.node = "", last
			}
		}
	default:
		s.t.Errorf("the command %s", command.Op)
	}
	return "", nil
}

func (s *stage) changes() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := strings.Join(s.log, ", ")
	s.log = nil
	return out
}

func (s *stage) start(body string) string {
	s.t.Helper()
	c := apitest.Call(s.t, s.k, body)
	if err := s.r.start(c); err != nil {
		s.t.Fatal(err)
	}
	var out struct{ Data struct{ ID string } }
	if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &out); err != nil {
		s.t.Fatal(err)
	}
	return out.Data.ID
}

func (s *stage) press(do func(*api.Call) error, id, body string) {
	s.t.Helper()
	if err := do(apitest.Call(s.t, s.k, body, "id", id)); err != nil {
		s.t.Fatal(err)
	}
}

// settled waits until a run stands still, and returns it.
func (s *stage) settled(id string) run {
	s.t.Helper()
	for range 2000 {
		one, err := find(apitest.Call(s.t, s.k, "", "id", id))
		if err != nil {
			s.t.Fatal(err)
		}
		if one.Status != running {
			return one
		}
		time.Sleep(5 * time.Millisecond)
	}
	s.t.Fatal("the run does not end")
	return run{}
}

func (s *stage) expect(one run, status, problem, changes string) {
	s.t.Helper()
	if one.Status != status || (problem == "") != (one.Problem == "") || !strings.Contains(one.Problem, problem) {
		s.t.Errorf("the run is %s: %q, not %s: %q", one.Status, one.Problem, status, problem)
	}
	if got := s.changes(); got != changes {
		s.t.Errorf("it did\n%s, not\n%s", got, changes)
	}
}

const (
	first  = "maintenance pve1, move web pve1 pve2, move dns pve1 pve2, noout pve1, update pve1, restart pve1, no noout pve1, no maintenance pve1, move web pve2 pve1, move dns pve2 pve1"
	second = "maintenance pve2, noout pve2, update pve2, restart pve2, no noout pve2, no maintenance pve2"
)

func TestRun(t *testing.T) {
	s := newStage(t)
	id := s.start(`{"connection":"c","kind":"update","nodes":["pve1","pve2","pve3"],"restart":true,"back":true}`)
	one := s.settled(id)
	s.expect(one, waiting, "pve1 is done", first)
	if n := one.Nodes[0]; n.State != finished || n.Maintenance || n.Noout != "" || len(n.Moved) != 0 || n.Packages != 2 || n.Before != "9.1.1" || n.After != "9.1.4" {
		t.Errorf("the first node %+v", n)
	}
	s.press(s.r.resume, id, "")
	one = s.settled(id)
	s.expect(one, done, "", second+", maintenance pve3, noout pve3, update pve3, restart pve3, no noout pve3, no maintenance pve3")
	if one.Finished == nil {
		t.Error("a run that is done has no end")
	}
	if s.guests["102"].runs || !s.guests["100"].runs {
		t.Error("a guest that was off runs now, or the other way round")
	}

	// Nothing is left to do now.
	one = s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1","pve2"],"restart":true,"ask":"every"}`))
	s.expect(one, done, "", "")
	if one.Nodes[0].State != current {
		t.Errorf("a node without updates is %s", one.Nodes[0].State)
	}
	var lines int
	if err := s.k.DB.QueryRow(t.Context(), `SELECT count(*) FROM cluster_run_lines WHERE run_id = $1`, id).Scan(&lines); err != nil || lines < 20 {
		t.Errorf("%d lines %v", lines, err)
	}
}

func TestStop(t *testing.T) {
	s := newStage(t)
	var id string
	s.before = func(what string) *trouble {
		if what == "update pve1" {
			if _, err := s.k.DB.Exec(context.Background(), `UPDATE cluster_runs SET halt = true`); err != nil {
				t.Error(err)
			}
		}
		return nil
	}
	id = s.start(`{"connection":"c","kind":"update","nodes":["pve1","pve2"],"restart":true,"back":true,"ask":"never"}`)
	s.expect(s.settled(id), ended, "", first)
	for _, do := range []func(*api.Call) error{s.r.resume, s.r.end, halt} {
		if no := (*api.Refusal)(nil); !errors.As(do(apitest.Call(t, s.k, "{}", "id", id)), &no) || no.Status != http.StatusConflict {
			t.Error("a run that has ended goes on")
		}
	}
}

func TestStuck(t *testing.T) {
	s := newStage(t)
	s.guests["100"].tied = true
	one := s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"restart":true,"back":true}`))
	s.expect(one, failed, "“web” (100): It uses devices of its node: hostpci0.", "")
	s.press(s.r.end, one.ID, `{}`)
	s.expect(s.settled(one.ID), ended, "", "")

	one = s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"restart":true,"back":true,"off":true}`))
	s.expect(one, done, "", "maintenance pve1, move dns pve1 pve2, shut down web, noout pve1, update pve1, restart pve1, no noout pve1, no maintenance pve1, start web, move dns pve2 pve1")

	// The guest that this server runs in, and one of high availability.
	s.nodes["pve1"].packages, s.guests["100"].mac = []pack{{"curl", "2", "3"}}, "BC:24:11:00:00:01"
	one = s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"off":true}`))
	if one.Status != failed || !strings.Contains(one.Problem, "This server itself runs in “web” (100)") || !s.guests["100"].runs {
		t.Errorf("the server shuts itself down: %+v", one)
	}
	s.press(s.r.end, one.ID, `{}`)
	s.settled(one.ID)
	s.guests["100"].mac, s.guests["100"].ha = "", true
	s.changes()
	one = s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"off":true}`))
	if one.Status != failed || !strings.Contains(one.Problem, "so nothing was moved") || !s.guests["100"].runs {
		t.Errorf("a guest of high availability is shut down: %+v", one)
	}
}

// A guest with a public address does not start where the network of that address is
// missing. The plan knows that, and it is asked once more right before each move.
func TestPublicNetworkIsMissing(t *testing.T) {
	const body = `{"connection":"c","kind":"update","nodes":["pve1"],"restart":true,"back":true}`
	s := newStage(t)
	delete(s.nodes, "pve3")
	s.third = true
	apitest.Exec(t, s.k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v', 't', 'c', 'V', 'v', 'shop')`)
	heldtest.Pool(t, s.k, "c")
	heldtest.Give(t, s.k, "c", "v", "lxc", 101, "bc:24:11:00:01:01", `{}`)
	apitest.Exec(t, s.k, `UPDATE public_ip_pools SET missing_on = '{pve2}'`)
	one := s.settled(s.start(body))
	s.expect(one, failed, "“dns” (101): The node pve2 does not have the network of its public address.", "")
	s.press(s.r.end, one.ID, `{}`)
	s.settled(one.ID)

	// The look at the cluster finds it out after the plan was made.
	apitest.Exec(t, s.k, `UPDATE public_ip_pools SET missing_on = '{}'`)
	s.changes()
	s.before = func(what string) *trouble {
		if strings.HasPrefix(what, "move web") {
			if _, err := s.k.DB.Exec(context.Background(), `UPDATE public_ip_pools SET missing_on = '{pve2}'`); err != nil {
				t.Error(err)
			}
		}
		return nil
	}
	one = s.settled(s.start(body))
	s.expect(one, failed, "does not have the network of its public address", "maintenance pve1, move web pve1 pve2")
	if g := s.guests["101"]; g.node != "pve1" || !g.runs {
		t.Errorf("the container is %+v", g)
	}
}

// Guests that the connection may not see would go down with the node.
func TestBlind(t *testing.T) {
	const body = `{"connection":"c","kind":"update","nodes":["pve1"],"restart":true}`
	s := newStage(t)
	s.guests["100"].hidden = true
	s.expect(s.settled(s.start(body)), failed, "Guest 100 runs on pve1", "")
	s = newStage(t)
	s.guests["101"].hidden = true
	s.expect(s.settled(s.start(body)), failed, "Guest 101 runs on pve1", "")

	// Somebody starts one while the node installs its updates.
	s = newStage(t)
	s.before = func(what string) *trouble {
		if what == "update pve1" {
			s.guests["104"] = &machine{name: "secret", kind: "qemu", node: "pve1", runs: true, hidden: true}
		}
		return nil
	}
	s.expect(s.settled(s.start(body)), failed, "Guest 104 runs on pve1", "maintenance pve1, move web pve1 pve2, move dns pve1 pve2, noout pve1, update pve1")

	// One that is on its way here runs already, and is still listed where it was.
	s = newStage(t)
	s.before = func(what string) *trouble {
		if what == "update pve1" {
			s.guests["100"].arrives = "pve1"
		}
		return nil
	}
	s.expect(s.settled(s.start(body)), failed, "Guest 100 runs on pve1", "maintenance pve1, move web pve1 pve2, move dns pve1 pve2, noout pve1, update pve1")

	// A node that does not say it is not empty.
	s = newStage(t)
	s.mute = true
	s.expect(s.settled(s.start(body)), failed, "does not say which guests run", "")
}

// Another guest takes the number of one that will be shut down, while the others move.
func TestReplacedBeforeShutdown(t *testing.T) {
	s := newStage(t)
	s.guests["100"].tied, s.guests["100"].id = true, "uuid=aaaa"
	s.before = func(what string) *trouble {
		if what == "move dns pve1 pve2" {
			s.guests["100"].id = "uuid=bbbb"
		}
		return nil
	}
	s.expect(s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"off":true}`)), failed, "another guest now", "maintenance pve1, move dns pve1 pve2")
}

// Nothing tells a container without network cards from a new one.
func TestUnknownGuestStaysOn(t *testing.T) {
	s := newStage(t)
	s.guests["100"].tied, s.guests["100"].id = true, "none"
	s.expect(s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"off":true}`)), failed, "Shut it down by hand", "")
}

// A guest that moved away is replaced on the other node, and stays there.
func TestReplacedGuestStaysAway(t *testing.T) {
	s := newStage(t)
	s.guests["100"].id = "uuid=aaaa"
	s.before = func(what string) *trouble {
		if what == "update pve1" {
			s.guests["100"].id = "uuid=bbbb"
		}
		return nil
	}
	one := s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"back":true}`))
	s.expect(one, done, "", "maintenance pve1, move web pve1 pve2, move dns pve1 pve2, noout pve1, update pve1, no noout pve1, no maintenance pve1, move dns pve2 pve1")
}

// The run shut a guest down, and finds another one under its number.
func TestReplacedGuestStaysOn(t *testing.T) {
	s := newStage(t)
	s.guests["100"].tied, s.guests["100"].id = true, "uuid=aaaa"
	s.before = func(what string) *trouble {
		if what == "shut down web" {
			return &trouble{exit: "timeout"}
		}
		return nil
	}
	one := s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"off":true}`))
	s.expect(one, failed, "timeout", "maintenance pve1, move dns pve1 pve2")
	s.before, s.guests["100"].id = nil, "uuid=bbbb"
	s.press(s.r.resume, one.ID, "")
	s.expect(s.settled(one.ID), failed, "another guest now", "")
}

// While the node is empty, somebody replaces a guest that was shut down.
func TestReplacedGuestStaysOff(t *testing.T) {
	s := newStage(t)
	s.guests["100"].tied, s.guests["100"].id = true, "uuid=aaaa"
	s.before = func(what string) *trouble {
		if what == "update pve1" {
			s.guests["100"].id = "uuid=bbbb"
		}
		return nil
	}
	one := s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"off":true}`))
	s.expect(one, done, "", "maintenance pve1, move dns pve1 pve2, shut down web, noout pve1, update pve1, no noout pve1, no maintenance pve1")
}

// A container is stopped for its move. When that fails, somebody has to know.
func TestReturnFails(t *testing.T) {
	s := newStage(t)
	stopped := true
	s.before = func(what string) *trouble {
		if what == "move dns pve2 pve1" {
			s.guests["101"].runs = !stopped
			return &trouble{exit: "migration aborted"}
		}
		return nil
	}
	const body = `{"connection":"c","kind":"update","nodes":["pve1"],"back":true}`
	one := s.settled(s.start(body))
	if s.expect(one, failed, "does not run any more", "maintenance pve1, move web pve1 pve2, move dns pve1 pve2, noout pve1, update pve1, no noout pve1, no maintenance pve1, move web pve2 pve1"); len(one.Nodes[0].Moved) != 1 {
		t.Errorf("the container is forgotten: %+v", one.Nodes[0])
	}
	s.press(s.r.resume, one.ID, "")
	s.expect(s.settled(one.ID), failed, "still does not run", "")
	stopped, s.guests["101"].runs = false, true
	s.press(s.r.resume, one.ID, "")
	s.expect(s.settled(one.ID), done, "", "")

	// One that still runs where it was is no reason to stop.
	s.guests["101"].node = "pve1"
	s.nodes["pve1"].packages = []pack{{"curl", "2", "3"}}
	if one = s.settled(s.start(body)); one.Status != done {
		t.Errorf("%+v", one)
	}
}

func TestFailures(t *testing.T) {
	s := newStage(t)
	fail := func(what string, how trouble) {
		s.before = func(got string) *trouble {
			if got == what {
				return &how
			}
			return nil
		}
	}
	const body = `{"connection":"c","kind":"update","nodes":["pve1","pve2"],"restart":true,"back":true,"ask":"never"}`
	fail("update pve1", trouble{})
	one := s.settled(s.start(body))
	s.expect(one, failed, "The end of its log: line 1\nline 2", "maintenance pve1, move web pve1 pve2, move dns pve1 pve2, noout pve1")
	if n := one.Nodes[0]; n.State != updating || !n.Maintenance || n.Noout != "pve1" || len(n.Moved) != 2 {
		t.Errorf("what the run did is not written down: %+v", n)
	}
	// A second run cannot begin beside it.
	if no := (*api.Refusal)(nil); !errors.As(s.r.start(apitest.Call(t, s.k, body)), &no) || no.Status != http.StatusConflict {
		t.Error("two runs for one cluster")
	}
	s.before = nil
	s.press(s.r.end, one.ID, `{}`)
	one = s.settled(one.ID)
	s.expect(one, ended, "", "no noout pve1, no maintenance pve1, move web pve2 pve1, move dns pve2 pve1")
	if one.Nodes[1].State != next {
		t.Errorf("the next node is %s", one.Nodes[1].State)
	}

	// A move that fails. To go on repeats only what is missing.
	fail("move dns pve1 pve2", trouble{exit: "migration aborted"})
	one = s.settled(s.start(body))
	s.expect(one, failed, "migration aborted", "maintenance pve1, move web pve1 pve2")
	s.before = nil
	s.press(s.r.resume, one.ID, "")
	s.expect(s.settled(one.ID), done, "", "move dns pve1 pve2, noout pve1, update pve1, restart pve1, no noout pve1, no maintenance pve1, move web pve2 pve1, move dns pve2 pve1, "+second)

	// An answer that is lost, although the guest moved.
	s.nodes["pve1"].packages = []pack{{"curl", "2", "3"}}
	fail("move web pve1 pve2", trouble{drop: true})
	one = s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"restart":true}`))
	s.expect(one, done, "", "maintenance pve1, move web pve1 pve2, move dns pve1 pve2, noout pve1, update pve1, no noout pve1, no maintenance pve1")
	if s.guests["100"].node != "pve2" {
		t.Error("a guest came back that should not")
	}
}

func TestRestart(t *testing.T) {
	s := newStage(t)
	s.guests = map[string]*machine{"103": s.guests["103"]}
	// The node does not come back.
	s.before = func(what string) *trouble {
		if what == "restart pve1" {
			return &trouble{err: errors.New("connection lost")}
		}
		return nil
	}
	one := s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"restart":true}`))
	s.expect(one, failed, "Look at its own console", "maintenance pve1, noout pve1, update pve1")
	s.before = nil
	s.press(s.r.end, one.ID, `{}`)
	s.expect(s.settled(one.ID), failed, "Node pve1 is offline, so nothing can be taken back", "")
	// Somebody starts it by hand. It does not restart again.
	s.nodes["pve1"].online, s.nodes["pve1"].booted, s.nodes["pve1"].kernel = true, time.Now(), false
	// To continue takes the run back again, and does not go on with it.
	s.press(s.r.resume, one.ID, "")
	s.expect(s.settled(one.ID), ended, "", "no noout pve1, no maintenance pve1")

	// The disks of the node are needed.
	s.safe = false
	one = s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve2"],"restart":true}`))
	s.expect(one, failed, "data would not be reachable without the disks of pve2", "maintenance pve2")
	s.press(s.r.end, one.ID, `{"as_is":true}`)
	if one = s.settled(one.ID); one.Status != ended || !one.Nodes[0].Maintenance {
		t.Errorf("closed as it is: %+v", one)
	}
}

func TestChecks(t *testing.T) {
	s := newStage(t)
	try := func(what, body string) {
		t.Helper()
		one := s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"restart":true` + body + `}`))
		s.expect(one, failed, what, "")
		s.press(s.r.end, one.ID, `{"as_is":true}`)
	}
	s.nodes["pve3"].maintenance = true
	try("Node pve3 is already in maintenance", "")
	s.nodes["pve3"].maintenance = false
	s.nodes["pve3"].online = false
	try("Node pve3 is offline", "")
	s.nodes["pve3"].online = true
	s.sick = "active+undersized+degraded"
	try("Ceph has 33 groups that are active+undersized+degraded", "")
	s.sick = "active+clean+scrubbing"
	s.nodes["pve1"].packages = []pack{{"pve-manager", "9.2.1", "10.0.1"}}
	try("a new main version", "")
	s.nodes["pve1"].packages = []pack{{"curl", "1", "2"}}
	s.nodes["pve1"].upgrade = "RUNNING"
	try("already installing", "")
	s.nodes["pve1"].upgrade = "COMPLETED"

	// Two nodes have no majority without one, and a third vote gives it.
	delete(s.nodes, "pve3")
	s.sick = "" // and no Ceph
	try("high availability would then restart the other nodes too", `,"alone":true`)
	s.guests["103"].ha = false
	try("nothing can be started or changed while it restarts", "")
	one := s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"restart":true,"alone":true}`))
	if one.Status != done || !strings.HasSuffix(s.changes(), "update pve1, restart pve1") {
		t.Errorf("two nodes without high availability: %+v", one)
	}
	s.lone = true
	if v, err := s.r.look(t.Context(), mustPVE(t, s)); err != nil || v.without("pve1") {
		t.Errorf("a third vote without a connection counts: %+v %v", v, err)
	}
	s.third, s.guests["103"].ha, s.guests["103"].node = true, true, "pve1"
	s.nodes["pve1"].packages, s.nodes["pve1"].kernel = []pack{{"curl", "1", "2"}}, true
	v, err := s.r.look(t.Context(), mustPVE(t, s))
	if err != nil || !v.without("pve1") {
		t.Errorf("a third vote does not count: %+v %v", v, err)
	}
}

func mustPVE(t *testing.T, s *stage) proxmox.Connection {
	conn, err := s.k.Loader.PVE(t.Context(), proxmox.System("default"), "c")
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestServerStops(t *testing.T) {
	s := newStage(t)
	s.before = func(what string) *trouble {
		if strings.HasPrefix(what, "move dns") {
			go s.r.stop()
			time.Sleep(20 * time.Millisecond)
		}
		return nil
	}
	id := s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"restart":true,"back":true}`)
	one := s.settled(id)
	if one.Status != interrupted || one.Finished != nil || len(one.Nodes[0].Moved) == 0 {
		t.Errorf("a server that stops leaves %+v", one)
	}
	s.before = nil
	s.changes()
	s.fresh()
	if err := s.r.start(apitest.Call(t, s.k, `{"connection":"c","kind":"update","nodes":["pve1"]}`)); err == nil {
		t.Error("another run begins beside one that was interrupted")
	}
	s.press(s.r.resume, id, "")
	one = s.settled(id)
	if one.Status != done || strings.Contains(s.changes(), "move dns pve1") {
		t.Errorf("a guest moved twice: %+v", one)
	}
	for _, g := range []string{"100", "101"} {
		if s.guests[g].node != "pve1" {
			t.Errorf("%s did not come back", g)
		}
	}

	// A crash leaves runs that nobody runs.
	apitest.Exec(t, s.k, `INSERT INTO cluster_runs (id, tenant_id, connection_id, kind, status, choices, nodes, owner, created_by, created_at, touched_at) VALUES ('x', 'default', 'c', 'update', 'running', '{}', '[]', 'elsewhere', 'root', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC')`)
	s.r.sweep(t.Context(), `owner <> $1 AND touched_at < $2`)
	if one := find1(t, s, "x"); one.Status != running {
		t.Error("the run of another server is taken for dead")
	}
	apitest.Exec(t, s.k, `UPDATE cluster_runs SET touched_at = touched_at - interval '4 minutes' WHERE id = 'x'`)
	s.r.sweep(t.Context(), `owner <> $1 AND touched_at < $2`)
	if one := find1(t, s, "x"); one.Status != interrupted || one.Problem != stopped {
		t.Errorf("a run that nobody runs is %+v", one)
	}
}

func find1(t *testing.T, s *stage, id string) run {
	one, err := find(apitest.Call(t, s.k, "", "id", id))
	if err != nil {
		t.Fatal(err)
	}
	return one
}

func TestEmptyNode(t *testing.T) {
	s := newStage(t)
	one := s.settled(s.start(`{"connection":"c","kind":"empty","nodes":["pve1"],"back":true}`))
	s.expect(one, waiting, "is empty and will stay so", "maintenance pve1, move web pve1 pve2, move dns pve1 pve2, noout pve1")
	s.press(s.r.resume, one.ID, "")
	s.expect(s.settled(one.ID), done, "", "no noout pve1, no maintenance pve1, move web pve2 pve1, move dns pve2 pve1")
}

func TestPreviewAndRefusals(t *testing.T) {
	s := newStage(t)
	s.guests["100"].tied = true
	c := apitest.Call(t, s.k, "")
	c.R.URL.RawQuery = "connection=c"
	if err := s.r.preview(c); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Data struct {
			Nodes []ahead
			HA    bool
		}
	}
	if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if n := out.Data.Nodes[0]; len(out.Data.Nodes) != 3 || !out.Data.HA || n.Name != "pve1" || n.Packages != 2 || n.Guests != 2 || n.Containers != 1 || len(n.Stuck) != 1 || n.Disks != 1 || !n.Majority || n.Problem != "" || n.Version != "9.1.1" {
		t.Errorf("the preview %+v", out.Data)
	}
	if got := s.changes(); got != "" {
		t.Errorf("a preview does %s", got)
	}
	for body, status := range map[string]int{
		`{"kind":"update","nodes":["pve1"]}`:                              400,
		`{"connection":"c","kind":"other","nodes":["pve1"]}`:              400,
		`{"connection":"c","kind":"update","nodes":[]}`:                   400,
		`{"connection":"c","kind":"update","nodes":["pve1","pve1"]}`:      400,
		`{"connection":"c","kind":"update","nodes":["pve9"]}`:             404,
		`{"connection":"c","kind":"update","nodes":["pve1; reboot"]}`:     404,
		`{"connection":"c","kind":"empty","nodes":["pve1","pve2"]}`:       400,
		`{"connection":"c","kind":"update","nodes":["pve1"],"ask":"now"}`: 400,
	} {
		if no := (*api.Refusal)(nil); !errors.As(s.r.start(apitest.Call(t, s.k, body)), &no) || no.Status != status {
			t.Errorf("%s: %v", body, no)
		}
	}
}

func TestUnknownCluster(t *testing.T) {
	s := newStage(t)
	if err := s.r.start(apitest.Call(t, s.k, `{"connection":"none","kind":"update","nodes":["pve1"]}`)); err == nil {
		t.Error("a run begins for a cluster that does not exist")
	}
}

func TestRights(t *testing.T) {
	s := newStage(t)
	see := "'automation.view', 'node.view', 'vm.view'"
	apitest.Exec(t, s.k,
		`INSERT INTO rbac_permissions (id, name, category) SELECT p, p, 'x' FROM unnest(ARRAY[`+see+`, 'automation.execute', 'node.manage', 'vm.migrate', 'vm.start', 'vm.stop']) p ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) SELECT r, r, now(), now() FROM unnest(ARRAY['half', 'see', 'most', 'all']) r`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'half', p FROM unnest(ARRAY['automation.view', 'node.view']) p`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT r, p FROM unnest(ARRAY[`+see+`]) p, unnest(ARRAY['see', 'most', 'all']) r`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT r, p FROM unnest(ARRAY['automation.execute', 'node.manage', 'vm.migrate']) p, unnest(ARRAY['most', 'all']) r`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'all', p FROM unnest(ARRAY['vm.start', 'vm.stop']) p`,
		`INSERT INTO users (id, email, role, created_at, updated_at) SELECT u, u || '@example.test', 'user', now(), now() FROM unnest(ARRAY['half', 'see', 'most', 'all']) u`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT u, 'default', true, now() FROM unnest(ARRAY['half', 'see', 'most', 'all']) u`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) SELECT u, u, u, 'global', 'default', now() FROM unnest(ARRAY['half', 'see', 'most', 'all']) u`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('other', 'other', 'Other', 'msp', now(), now())`,
		`INSERT INTO cluster_runs (id, tenant_id, connection_id, kind, status, choices, nodes, owner, created_by, created_at, touched_at) VALUES ('foreign', 'other', 'c', 'update', 'waiting', '{}', '[]', 'x', 'root', now(), now())`)
	as := func(user, body string, params ...string) *api.Call {
		c := apitest.Call(t, s.k, body, params...)
		c.Caller.UserID = user
		return c
	}
	refused := func(err error) bool {
		no := (*api.Refusal)(nil)
		return errors.As(err, &no) && no.Status == http.StatusForbidden
	}
	for user, want := range map[string][4]bool{"half": {}, "see": {true}, "most": {true, true, false, true}, "all": {true, true, true, true}} {
		plain, off := mayRun(as(user, ""), update, "c", false), mayRun(as(user, ""), update, "c", true)
		if got := [4]bool{list(as(user, "")) == nil, plain == nil, off == nil, plain == nil}; got != want {
			t.Errorf("%s may %v, not %v", user, got, want)
		}
		if !want[1] {
			if err := s.r.start(as(user, `{"connection":"c","kind":"update","nodes":["pve1"]}`)); !refused(err) {
				t.Errorf("%s starts a run: %v", user, err)
			}
		}
	}
	for name, do := range map[string]func(*api.Call) error{"read": read, "continue": s.r.resume, "stop": halt, "end": s.r.end} {
		if no := (*api.Refusal)(nil); !errors.As(do(as("root", "{}", "id", "foreign")), &no) || no.Status != http.StatusNotFound {
			t.Errorf("%s reaches the run of another tenant", name)
		}
	}
	apitest.Exec(t, s.k, `UPDATE cluster_runs SET tenant_id = 'default', choices = '{"off":true}' WHERE id = 'foreign'`)
	for name, do := range map[string]func(*api.Call) error{"continue": s.r.resume, "end": s.r.end, "stop": halt} {
		// The choice to shut guests down belongs to the run, so it needs that right.
		if !refused(do(as("most", "{}", "id", "foreign"))) {
			t.Errorf("%s without the right to shut guests down", name)
		}
	}
	if !refused(halt(as("see", "", "id", "foreign"))) {
		t.Error("somebody who may only look stops a run")
	}
}

// Somebody deletes a guest while its node is empty. The others still come back.
func TestDeletedGuest(t *testing.T) {
	s := newStage(t)
	s.guests["100"].tied = true
	s.guests["104"] = &machine{name: "mail", kind: "qemu", node: "pve1", runs: true, tied: true}
	s.before = func(what string) *trouble {
		if what == "update pve1" {
			delete(s.guests, "100")
		}
		return nil
	}
	one := s.settled(s.start(`{"connection":"c","kind":"update","nodes":["pve1"],"off":true,"back":true}`))
	if one.Status != done || !s.guests["104"].runs || s.guests["101"].node != "pve1" {
		t.Errorf("%s %q: mail runs %v, dns is on %s", one.Status, one.Problem, s.guests["104"].runs, s.guests["101"].node)
	}
}

// The database is away when a run ends. Its end is stored once it is back.
func TestEndIsStoredLater(t *testing.T) {
	s := newStage(t)
	s.before = func(what string) *trouble {
		if what == "update pve1" {
			if _, err := s.k.DB.Exec(context.Background(), `ALTER TABLE cluster_runs RENAME TO away`); err != nil {
				t.Error(err)
			}
			time.AfterFunc(300*time.Millisecond, func() {
				if _, err := s.k.DB.Exec(context.Background(), `ALTER TABLE away RENAME TO cluster_runs`); err != nil {
					t.Error(err)
				}
			})
		}
		return nil
	}
	id := s.start(`{"connection":"c","kind":"update","nodes":["pve1"]}`)
	time.Sleep(time.Second)
	if one := s.settled(id); one.Status != failed || !strings.Contains(one.Problem, "cannot be stored") {
		t.Errorf("the run is %s: %s", one.Status, one.Problem)
	}
}

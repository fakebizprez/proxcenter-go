package guests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image/jpeg"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// node stands in for Proxmox. A path without an answer is refused.
type node struct {
	mu      sync.Mutex
	answers map[string]any
	calls   []string
	wait    time.Duration
	now     int
	most    int // calls at once
}

func (n *node) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	n.mu.Lock()
	n.calls = append(n.calls, path)
	n.now++
	n.most = max(n.most, n.now)
	data, ok := n.answers[path]
	n.mu.Unlock()
	time.Sleep(n.wait)
	n.mu.Lock()
	n.now--
	n.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func (n *node) answer(path string, data any) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.answers[path] = data
}

func (n *node) count(path string) (found int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, c := range n.calls {
		if c == path {
			found++
		}
	}
	return found
}

func standIn(t *testing.T, answers map[string]any) (*node, proxmox.Connection) {
	n := &node{answers: answers}
	server := httptest.NewServer(n)
	t.Cleanup(server.Close)
	return n, proxmox.Connection{ID: "c1", BaseURL: server.URL, Token: "root@pam!t=s"}
}

func TestAnAgentThatDoesNotAnswerIsLeftAlone(t *testing.T) {
	k := apitest.New(t)
	n, conn := standIn(t, map[string]any{})
	a := &agents{}
	call := func(vmid string, mute bool) error {
		_, err := a.call(t.Context(), k.Proxmox, conn, guest{"c1", "qemu", "pve1", vmid}, "info", mute, time.Time{})
		return err
	}
	for _, mute := range []bool{false, true, true} { // still starting, then not there
		if call("1", mute) == nil {
			t.Error("no error from an agent that is not there")
		}
	}
	if got := n.count("/nodes/pve1/qemu/1/agent/info"); got != 2 {
		t.Errorf("%d calls, want 2", got)
	}
	n.answer("/nodes/pve1/qemu/2/agent/info", object{})
	if err := call("2", true); err != nil {
		t.Errorf("another guest: %v", err)
	}
	if _, err := a.call(t.Context(), k.Proxmox, conn, guest{"c1", "qemu", "pve1", "2"}, "info", true, time.Now().Add(-time.Second)); err != errLate {
		t.Errorf("a call after its time: %v", err)
	}
}

func TestANodeGetsFewCallsAtOnce(t *testing.T) {
	k := apitest.New(t)
	n, conn := standIn(t, map[string]any{})
	n.wait = 20 * time.Millisecond
	a := &agents{}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			_, _ = a.call(t.Context(), k.Proxmox, conn, guest{"c1", "qemu", "pve1", fmt.Sprint(i)}, "info", true, time.Time{})
		})
	}
	wg.Wait()
	if n.most > callsPerNode || len(n.calls) != 8 {
		t.Errorf("%d of %d calls at once, want at most %d of 8", n.most, len(n.calls), callsPerNode)
	}
}

func TestEncodesAScreen(t *testing.T) {
	for name, tt := range map[string]struct {
		ppm           string
		width, height int
	}{
		"plain":            {"P6\n2 1\n255\n" + strings.Repeat("a", 6), 2, 1},
		"with comments":    {"P6 # made by QEMU\n# more\n1 2 # size\n255\n" + strings.Repeat("a", 6), 1, 2},
		"two bytes each":   {"P6 1 1 65535\n" + strings.Repeat("a", 6), 1, 1},
		"too short":        {"P6\n2 2\n255\nabc", 0, 0},
		"another format":   {"P5\n1 1\n255\nabc", 0, 0},
		"without a size":   {"P6\nx 1\n255\nabc", 0, 0},
		"larger than JPEG": {"P6\n70000 1\n255\n" + strings.Repeat("a", 210000), 0, 0},
		"only a comment":   {"#", 0, 0},
		"empty":            {"", 0, 0},
	} {
		out := encode([]byte(tt.ppm))
		if (out == nil) != (tt.width == 0) {
			t.Errorf("%s: %d bytes", name, len(out))
		}
		if out != nil {
			if size, err := jpeg.DecodeConfig(bytes.NewReader(out)); err != nil || size.Width != tt.width || size.Height != tt.height {
				t.Errorf("%s: %+v, %v", name, size, err)
			}
		}
	}
}

func TestAPictureIsKeptForWhereTheGuestWas(t *testing.T) {
	var s screens
	g := guest{"c1", "qemu", "pve1", "100"}
	s.keep(g, picture{[]byte("x"), "pve2", time.Now()})
	for _, at := range []string{"pve1", "pve2"} {
		g.node = at
		if p, ok := s.last(g); !ok || p.node != "pve2" {
			t.Errorf("on %s: %+v, %v", at, p, ok)
		}
	}
	s.pictures[g] = picture{node: "pve2", at: time.Now().Add(-pictureFor)}
	if _, ok := s.last(g); ok {
		t.Error("an old picture was used")
	}
}

func TestATrendWithoutAHistoryIsTheStateNow(t *testing.T) {
	k := apitest.New(t)
	_, conn := standIn(t, map[string]any{
		"/nodes/pve1/qemu/100/rrddata":        []object{{"time": 1}},
		"/nodes/pve1/qemu/100/status/current": object{"cpu": 0.256, "mem": 1, "maxmem": 3},
	})
	got := guest{"c1", "qemu", "pve1", "100"}.trend(apitest.Call(t, k, ""), conn, "hour")
	if len(got.points) != 1 || got.points[0].CPU != 26 || got.points[0].Memory != 33 || got.points[0].In != nil {
		t.Errorf("%+v", got.points)
	}
	got = guest{"c1", "qemu", "pve1", "101"}.trend(apitest.Call(t, k, ""), conn, "hour")
	if len(got.points) != 0 || got.steps[len(got.steps)-1]["step"] != "fallback_skipped" {
		t.Errorf("%+v", got)
	}
}

func newInventory(t *testing.T, conn proxmox.Connection) *fleet {
	return (&inventory{agents: &agents{}}).of(conn)
}

func eventually(t *testing.T, done func() bool) {
	t.Helper()
	for range 500 {
		if done() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("it did not happen")
}

func TestAddressesAreReadInTheBackground(t *testing.T) {
	k := apitest.New(t)
	const path = "/nodes/pve1/qemu/100/agent/network-get-interfaces"
	n, conn := standIn(t, map[string]any{
		path: object{"result": []object{
			{"name": "lo", "ip-addresses": []object{{"ip-address": "127.0.0.1"}}},
			{"name": "eth0", "hardware-address": "bc:24:11:00:00:01", "ip-addresses": []object{{"ip-address": "10.0.0.5"}, {"ip-address": "fe80::1%2"}}},
		}},
		"/nodes/pve1/lxc/200/interfaces": []object{{"name": "eth0", "hwaddr": "BC:24:11:00:00:02", "inet": "10.0.0.6/24"}},
	})
	c := newInventory(t, conn)
	list := func() (vm, ct, fixed *row) {
		vm = &row{Conn: "c1", Type: "qemu", Node: "pve1", VMID: "100", Status: "running", facts: facts{Agent: true, Fixed: []string{"10.0.0.9"}}}
		ct = &row{Conn: "c1", Type: "lxc", Node: "pve1", VMID: "200", Status: "running"}
		fixed = &row{Conn: "c1", Type: "lxc", Node: "pve1", VMID: "201", Status: "running", facts: facts{Fixed: []string{"10.0.0.7"}}}
		return vm, ct, fixed
	}
	ready := func() bool { c.mu.Lock(); defer c.mu.Unlock(); return !c.indexing && c.live != nil }
	add := func(refresh bool, change func(vm *row)) (first bool, vm, ct *row) {
		vm, ct, fixed := list()
		change(vm)
		return c.addAddresses(t.Context(), k.Proxmox, conn, []*row{vm, ct, fixed}, refresh), vm, ct
	}
	same := func(*row) {}

	if first, vm, _ := add(true, same); !first || !slices.Equal(vm.IPs, []string{"10.0.0.9"}) {
		t.Errorf("the first list: first %v, %v", first, vm.IPs)
	}
	eventually(t, ready)
	first, vm, ct := add(true, same)
	if first || !slices.Equal(vm.IPs, []string{"10.0.0.9", "10.0.0.5"}) || !slices.Equal(vm.MACs, []string{"BC:24:11:00:00:01"}) || len(vm.Stale) != 0 || !slices.Equal(ct.IPs, []string{"10.0.0.6"}) {
		t.Errorf("first %v, machine %+v, container %v", first, vm, ct.IPs)
	}

	// The guest stops. Its last address stays, marked as old.
	again := func() {
		c.mu.Lock()
		c.indexed = time.Time{}
		c.mu.Unlock()
	}
	again()
	stop := func(vm *row) { vm.Status = "stopped" }
	add(true, stop)
	eventually(t, ready)
	if _, vm, _ = add(false, stop); !slices.Equal(vm.Stale, []string{"10.0.0.5"}) || len(vm.IPs) != 2 {
		t.Errorf("a stopped guest: %v, old %v", vm.IPs, vm.Stale)
	}
	if n.count(path) != 1 || n.count("/nodes/pve1/lxc/201/interfaces") != 0 {
		t.Errorf("calls: %v", n.calls)
	}

	// A guest that is deleted takes its address along.
	c.inv.forget(guest{"c1", "qemu", "pve1", "100"})
	if _, vm, _ = add(false, same); len(vm.IPs) != 1 {
		t.Errorf("a new guest with the number of a deleted one has %v", vm.IPs)
	}
}

func TestRequestsShareOneRead(t *testing.T) {
	k := apitest.New(t)
	n, conn := standIn(t, map[string]any{
		"/cluster/resources": []object{{"type": "qemu", "vmid": 100, "node": "pve1"}}, "/nodes": []object{}, "/nodes/pve1/qemu/100/config": object{"cores": 2},
	})
	n.wait = 50 * time.Millisecond
	c := newInventory(t, conn)
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			l, err := c.list(t.Context(), k.Proxmox, conn, false)
			if err != nil || !l.guestsOK || len(l.guests) != 1 {
				t.Errorf("%+v, %v", l, err)
			}
			r := &row{Conn: "c1", Type: "qemu", Node: "pve1", VMID: "100"}
			c.readConfigs(t.Context(), k.Proxmox, conn, []*row{r}, nil, false)
			oldest := time.Now().Add(time.Hour)
			if c.addConfigs([]*row{r}, &oldest) || r.Cores == nil || *r.Cores != 2 {
				t.Errorf("%+v", r)
			}
		})
	}
	wg.Wait()
	if len(n.calls) != 3 {
		t.Errorf("calls: %v", n.calls)
	}
	if !c.mayForce() || c.mayForce() {
		t.Error("everything may be read again once, not twice")
	}
	// A disk that grew makes the configuration old. A node that is off is not asked.
	r := &row{Conn: "c1", Type: "qemu", Node: "pve1", VMID: "100", MaxDisk: 5}
	c.readConfigs(t.Context(), k.Proxmox, conn, []*row{r}, map[string]bool{}, false)
	oldest := time.Now()
	if !c.addConfigs([]*row{r}, &oldest) || len(n.calls) != 3 {
		t.Errorf("calls: %v", n.calls)
	}
}

func TestASlowClusterRests(t *testing.T) {
	k := apitest.New(t)
	n, conn := standIn(t, map[string]any{})
	c := newInventory(t, conn)
	gt := &gate{until: time.Now().Add(time.Minute)}
	gt.slow.Store(true)
	done := make(chan struct{})
	c.readConfig(t.Context(), k.Proxmox, conn, guest{"c1", "qemu", "pve1", "1"}, 0, gt, "qemu/1", done)
	r := &row{Conn: "c1", Type: "qemu", Node: "pve1", VMID: "2"}
	c.readConfigs(t.Context(), k.Proxmox, conn, []*row{r}, nil, true)
	if len(n.calls) != 0 {
		t.Errorf("calls: %v", n.calls)
	}
}

func TestDetailsThatFoundNoTimeArePending(t *testing.T) {
	k := apitest.New(t)
	_, conn := standIn(t, map[string]any{"/nodes/pve1/lxc/1/config": object{}, "/nodes/pve1/lxc/1/snapshot": []object{}})
	a := &addresses{agents: &agents{}}
	g := wanted{guest{"c1", "lxc", "pve1", "1"}, ""}
	if _, err := a.read(t.Context(), k.Proxmox, conn, g, time.Now().Add(-time.Second)); err != errLate {
		t.Errorf("no time: %v", err)
	}
	if d, err := a.read(t.Context(), k.Proxmox, conn, g, time.Now().Add(time.Minute)); err != nil || d.Snapshots == nil {
		t.Errorf("%+v, %v", d, err)
	}
}

func TestRecentValuesAreForgotten(t *testing.T) {
	var r recent[int]
	r.keep(guest{vmid: "old"}, 1, -time.Second)
	if _, ok := r.get(guest{vmid: "old"}); ok {
		t.Error("an old value was used")
	}
	for i := range 10_050 {
		r.keep(guest{vmid: fmt.Sprint(i)}, i, time.Minute)
	}
	if len(r.values) > 10_000 {
		t.Errorf("%d values kept", len(r.values))
	}
}

func TestWritesNumbersAsNodeDoes(t *testing.T) {
	for n, want := range map[float64]string{0: "0 B", 1: "1 B", 1023: "1023 B", 1152: "1.13 KiB", 1536: "1.5 KiB", 2739.2: "2.67 KiB", 1 << 40: "1 TiB", 5 << 60: "5120 PiB"} {
		if got := bytesText(n); got != want {
			t.Errorf("%v bytes: %q, want %q", n, got, want)
		}
	}
	for s, want := range map[float64]string{-5: "0s", 0: "0s", 59: "0m", 3600: "1h 0m", 90061: "1d 1h"} {
		if got := uptime(s); got != want {
			t.Errorf("%v seconds: %q, want %q", s, got, want)
		}
	}
	at := time.Date(2026, 1, 2, 13, 4, 5, 0, time.UTC)
	for locale, want := range map[string]string{
		"en": "1/2/2026, 1:04:05 PM", "fr": "02/01/2026 13:04:05", "de": "2.1.2026, 13:04:05", "es": "2/1/2026, 13:04:05",
		"zh-CN": "2026/1/2 13:04:05", "zh-TW": "2026/1/2\u2009下午1:04:05", "ko": "2026. 1. 2. 오후 1:04:05",
	} {
		if got := localTime(at, locale); got != want {
			t.Errorf("%s: %q, want %q", locale, got, want)
		}
	}
}

func TestFindsWhereAClusterBacksUpTo(t *testing.T) {
	print := strings.Repeat("ab:", 31) + "AB"
	s := server{BaseURL: "https://[2001:DB8::1]:8007", Fingerprint: print}
	storages := []object{
		{"type": "pbs", "server": "2001:db8::1", "datastore": "a"},
		{"type": "pbs", "server": "other", "fingerprint": strings.ToUpper(print), "datastore": "b", "namespace": "n"},
		{"type": "pbs", "server": "other", "datastore": "c"},
		{"type": "dir", "server": "2001:db8::1", "datastore": "d"},
	}
	if got, want := s.usedBy(storages, nil), []place{{"a", ""}, {"b", "n"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	if got := s.usedBy(storages, []place{{"b", "n"}, {"c", ""}}); !reflect.DeepEqual(got, []place{{"b", "n"}}) {
		t.Errorf("within a tenant: %v", got)
	}
	if got := s.usedBy(storages, []place{}); len(got) != 0 {
		t.Errorf("for a tenant without backups: %v", got)
	}
}

func TestOneRequestReadsFewStorages(t *testing.T) {
	k := apitest.New(t)
	resources, answers := []object{}, map[string]any{}
	for i := range 40 {
		name := fmt.Sprintf("n%d", i)
		resources = append(resources, object{"type": "node", "node": name, "status": "online"}, object{"type": "storage", "storage": "local", "node": name, "shared": 0})
		answers["/nodes/"+name+"/storage/local/content"] = []object{}
	}
	answers["/cluster/resources"] = resources
	n, conn := standIn(t, answers)
	f := finder{c: apitest.Call(t, k, ""), vmid: "100", zone: time.UTC}
	_, warnings := f.archives(conn, []object{{"storage": "local", "type": "dir", "content": "backup"}}, "n39")
	if len(n.calls) != 1+mostArchivePlaces || n.count("/nodes/n39/storage/local/content") != 1 || !slices.Equal(warnings, []string{"vzdump scan truncated to 32 node/storage pairs"}) {
		t.Errorf("%d calls, %v", len(n.calls), warnings)
	}
}

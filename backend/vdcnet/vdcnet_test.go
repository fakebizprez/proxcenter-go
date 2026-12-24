package vdcnet

import (
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

func TestParseSubnet(t *testing.T) {
	for in, want := range map[string]subnet{
		"10.0.0.7/24": {24, 0x0a000001, 0x0a0000fe}, "10.0.0.6/31": {31, 0x0a000006, 0x0a000007}, "255.255.255.255/32": {32, 0xffffffff, 0xffffffff},
		"0.0.0.0/0": {0, 1, 0xfffffffe}, "10.0.0.0/30 and more": {30, 0x0a000001, 0x0a000002},
	} {
		if got, ok := parseSubnet(in); !ok || got != want {
			t.Errorf("%s: %+v %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "10.0.0.0", "10.0.0.0/", "10.0.0.0/33", "10.0.0.0/-1", "10.0.0/8", "010.0.0.0/8", "::1/64", "::ffff:10.0.0.1/24"} {
		if got, ok := parseSubnet(in); ok {
			t.Errorf("%s is read as %+v", in, got)
		}
	}
	if got := ipText(0xc8000005); got != "200.0.0.5" {
		t.Error(got)
	}
}

func TestUsable(t *testing.T) {
	for _, tt := range []struct {
		cidr, gateway string
		want          int
	}{{"10.0.0.0/24", "10.0.0.1", 253}, {"10.0.0.0/24", "10.0.1.1", 254}, {"10.0.0.0/32", "10.0.0.0", 0}, {"odd", "10.0.0.1", 0}} {
		if got := usable(tt.cidr, tt.gateway); got != tt.want {
			t.Errorf("%s: %d", tt.cidr, got)
		}
	}
}

func TestNameServers(t *testing.T) {
	csv, ok := nameServers([]any{" 1.1.1.1 ", "", nil, 5.0, "8.8.8.8, 9.9.9.9"})
	if !ok || csv == nil || *csv != "1.1.1.1,5,8.8.8.8,9.9.9.9" {
		t.Error(csv, ok)
	}
	if csv, ok := nameServers(" , "); csv != nil || !ok {
		t.Error("no name servers are not nothing")
	}
	if _, ok := nameServers(5.0); ok {
		t.Error("a number is read as name servers")
	}
}

func TestAddressesOn(t *testing.T) {
	got := addressesOn(map[string]any{
		"net0": "virtio=BC:24:11:00:00:01,bridge=v1", "ipconfig0": "ip=10.0.0.1/24,ip=10.0.0.9/24",
		"net1": "virtio,bridge=v2", "ipconfig1": "ip=10.0.0.2/24",
		"net2": "bridge=v2, bridge = v1", "ipconfig2": "gw=1.1.1.1, ip = 10.0.0.3",
		"net3": "bridge=v1", "ipconfig3": "ip=dhcp", "net4": "bridge=v1", "netx": "bridge=v1", "ipconfigx": "ip=10.0.0.4",
	}, "v1")
	slices.Sort(got)
	if !slices.Equal(got, []int{0x0a000001, 0x0a000003}) {
		t.Errorf("%x", got)
	}
}

func TestRandomMAC(t *testing.T) {
	a, b := randomMAC(), randomMAC()
	if form := regexp.MustCompile(`^BC:24:11(:[0-9A-F]{2}){3}$`); !form.MatchString(a) || !form.MatchString(b) || a == b {
		t.Error(a, b)
	}
}

func TestZones(t *testing.T) {
	mtu, other := 1400, 1500
	z := zoneConfig{[]string{"a", "b"}, &mtu}
	for _, tt := range []struct {
		zone zoneConfig
		same bool
	}{{zoneConfig{[]string{"b", "a", "a"}, &mtu}, true}, {zoneConfig{[]string{"a"}, &mtu}, false}, {zoneConfig{[]string{"a", "c"}, &mtu}, false},
		{zoneConfig{[]string{"a", "b"}, &other}, false}, {zoneConfig{[]string{"a", "b"}, nil}, false}} {
		if z.equal(tt.zone) != tt.same {
			t.Errorf("%+v", tt.zone)
		}
	}
	for _, in := range []any{" 10.0.0.1, 10.0.0.2;10.0.0.1\n", []any{"10.0.0.1 ", "", "10.0.0.2"}} {
		if got := parsePeers(in); !slices.Equal(got, []string{"10.0.0.1", "10.0.0.2"}) {
			t.Errorf("%v: %v", in, got)
		}
	}
	if got := parsePeers(nil); len(got) != 0 {
		t.Error(got)
	}
	nodes := map[string]string{"pve10": "3", "pve2": "2", "pve1": "1"}
	if got := nodeAddresses(vdc.Transport{NodeAddresses: nodes}); !slices.Equal(got, []string{"1", "2", "3"}) {
		t.Error(got)
	}
}

func TestPing(t *testing.T) {
	want := `for p in '10.0.0.1' 'fd00::1'; do if ping -c 1 -W 1 -q "$p" >/dev/null 2>&1; then echo "$p ok"; else echo "$p ko"; fi; done`
	if got := pingCommand([]string{"10.0.0.1", "fd00::1"}); got != want {
		t.Error(got)
	}
	got := readPing("hello\n10.0.0.1 ok\r\nfd00::1 ko\n10.0.0.2 maybe\n")
	if !reflect.DeepEqual(got, map[string]string{"10.0.0.1": "reachable", "fd00::1": "unreachable"}) {
		t.Error(got)
	}
}

func TestStatus(t *testing.T) {
	for text, want := range map[string]int{
		`Tenant network: not found: x`: 404, `Tenant network: "x" already exists for this tenant.`: 409, `Tenant network: 2 guest NIC(s) still use "x"`: 409,
		`Failed to create SDN VNet "x": no`: 502, `vDC not found: x`: 404, `Tenant not found: x`: 400, `Tenant network: odd`: 400, `PVE 500`: 500,
	} {
		if got := networkStatus(text); got != want {
			t.Errorf("%s: %d", text, got)
		}
	}
	if got := addStatus(`Failed to create SDN VNet "x": it already exists`); got != 409 {
		t.Error(got)
	}
}

// Changes to one cluster never overlap, and the ones that wait share one.
func TestQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			q             queue
			work          sync.WaitGroup
			running, runs atomic.Int32
		)
		odd := errors.New("odd")
		apply := func() error {
			if running.Add(1) > 1 {
				t.Error("two at the same time")
			}
			defer running.Add(-1)
			runs.Add(1)
			time.Sleep(time.Second)
			return odd
		}
		for range 10 {
			work.Go(func() {
				if err := q.do("a", apply); err != odd {
					t.Error(err)
				}
			})
			synctest.Wait()
		}
		work.Wait()
		if runs.Load() != 2 {
			t.Errorf("%d runs, want the first and one for the rest", runs.Load())
		}
		if len(q.slots) != 0 {
			t.Error("the queue keeps a cluster")
		}
		_ = q.do("a", apply)
		if runs.Load() != 3 {
			t.Error("a later change was not applied")
		}
	})
}

func TestFreeName(t *testing.T) {
	tries := 0
	name, err := freeName("seed", func(string) (bool, error) { tries++; return tries < 3, nil })
	if err != nil || name != named("seed#2") {
		t.Error(name, err)
	}
	if _, err := freeName("seed", func(string) (bool, error) { return true, nil }); err == nil || !strings.Contains(err.Error(), "seed") {
		t.Error(err)
	}
}

// A shared network has guests on several clusters, and another tenant can have
// a guest with the same number on this one.
func TestAttach(t *testing.T) {
	id := 100
	list := []allocation{
		{VMID: &id, connection: "c1", pool: "ours"},
		{VMID: &id, connection: "c2", pool: "ours"},
		{VMID: &id, connection: "c1", pool: "gone"},
		{connection: "c1", pool: "ours"},
	}
	attach(list, map[int]*guest{100: {Name: "web", pool: "ours"}}, "c1")
	if list[0].VM == nil || list[0].VM.Name != "web" {
		t.Error("the own guest is missing")
	}
	for i, a := range list[1:] {
		if a.VM != nil {
			t.Errorf("address %d shows a guest that does not have it", i+1)
		}
	}
}

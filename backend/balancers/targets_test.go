package balancers

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// refused returns the answer of a refusal.
func refused(err error) (status int, text string) {
	var no *api.Refusal
	if !errors.As(err, &no) {
		return 0, ""
	}
	body, _ := no.Body.(object)
	text, _ = body["error"].(string)
	return no.Status, text
}

func TestTargets(t *testing.T) {
	s := newStage(t)
	s.gives("front", "v1", "10.0.0.5", "BC:24:11:00:00:05", 0) // of a balancer
	s.machine(108, "vdc-acme-shop", "front", "BC:24:11:00:01:08")
	s.gives("front", "v1", "10.0.0.18", "BC:24:11:00:09:99", 108) // of the guest that had the number before
	s.machine(109, "", "front", "BC:24:11:00:01:09")              // in no vDC
	s.gives("front", "v1", "10.0.0.19", "BC:24:11:00:01:09", 109)
	s.role("sees-one", "vm.view", "balancer.manage")
	s.user("one", "acme", "sees-one", "vm", "c1:pve1:qemu:105")
	guest := func(vmid int) target { return target{VMID: vmid, Port: 80, Weight: 1} }
	at := func(text string) target { return target{Address: ip(text), Port: 80, Weight: 1} }
	settle := func(user string, tg target) (target, error) {
		t.Helper()
		f, err := fieldOf(t.Context(), s.Kit, "v1", "front")
		if err != nil {
			t.Fatal(err)
		}
		return tg, f.settle(s.call(user, "acme"), &tg)
	}
	got, err := settle("ann", guest(105))
	if err != nil || got.Address != ip("10.0.0.11") || got.MAC != webMAC {
		t.Errorf("a guest of the vDC: %+v, %v", got, err)
	}
	for _, text := range []string{"10.0.0.12", "10.0.0.77", "10.0.0.11"} {
		if got, err := settle("ann", at(text)); err != nil || got.Address != ip(text) || got.VMID != 0 || got.MAC != "" {
			t.Errorf("the address %s: %+v, %v", text, got, err)
		}
	}

	// Nobody learns which of these it was.
	replaced := guest(105)
	replaced.MAC = "BC:24:11:00:0A:AA"
	_, nobody := settle("ann", guest(999))
	status, same := refused(nobody)
	if status != http.StatusBadRequest || same == "" {
		t.Fatalf("a number nobody has: %v", nobody)
	}
	for name, test := range map[string]struct {
		user string
		tg   target
	}{
		"of a neighbor":                {"ann", guest(205)},
		"in no vDC":                    {"ann", guest(109)},
		"in another network":           {"ann", guest(107)},
		"a container without a row":    {"ann", guest(106)},
		"a used number":                {"ann", guest(108)},
		"the one chosen before is not": {"ann", replaced},
	} {
		if _, err := settle(test.user, test.tg); err == nil {
			t.Errorf("a guest %s is taken", name)
		} else if status, text := refused(err); status != http.StatusBadRequest || text != same {
			t.Errorf("a guest %s: %d %s", name, status, text)
		}
	}
	s.exec(`UPDATE rbac_user_roles SET scope_target = 'c1:pve1:qemu:107' WHERE user_id = 'one'`)
	if _, err := settle("one", guest(105)); err == nil {
		t.Error("a guest that the caller does not see is taken")
	} else if status, text := refused(err); status != http.StatusBadRequest || text != same {
		t.Errorf("a guest that the caller does not see: %d %s", status, text)
	}

	for name, text := range map[string]string{"the gateway": "10.0.0.1", "the first": "10.0.0.0", "the last": "10.0.0.255", "a balancer": "10.0.0.5", "outside": "10.0.1.7", "this machine": "127.0.0.1", "IPv6": "fe80::1"} {
		if _, err := settle("ann", at(text)); err == nil {
			t.Errorf("%s is a target", name)
		} else if status, _ := refused(err); status != http.StatusBadRequest {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := settle("ann", target{Port: 80, Weight: 1}); err == nil {
		t.Error("nothing is a target")
	}

	// Its node is off. It stays, and cannot be chosen anew.
	s.lab.Power("pve1", false)
	if got, err := settle("ann", got); err != nil || got.Address != ip("10.0.0.11") || got.MAC != webMAC {
		t.Errorf("a target whose guest cannot be read: %+v, %v", got, err)
	}
	if _, err := settle("ann", guest(105)); err == nil {
		t.Error("a guest that cannot be read is a new target")
	}
}

// The network of a balancer must be one of the vDC whose addresses are managed.
func TestNetworks(t *testing.T) {
	s := newStage(t)
	s.network("small", "v1", "10.0.7.0/30", 11)
	s.network("local", "v1", "127.0.8.0/24", 12)
	s.network("around", "v1", "169.0.0.0/8", 13)
	s.network("unmanaged", "v1", "10.0.8.0/24", 14)
	s.exec(`UPDATE vdc_subnets SET ipam_enabled = false WHERE vnet_id = 'unmanaged'`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('bare', 'v1', 'bare', 'Bare', 15)`)
	public := netip.MustParsePrefix("192.88.99.0/24")
	s.network("same", "v1", "192.88.0.0/16", 16)
	try := func(network string) error {
		f, err := fieldOf(t.Context(), s.Kit, "v1", network)
		if err != nil {
			return err
		}
		return f.fits(public)
	}
	if err := try("front"); err != nil {
		t.Errorf("a network of the vDC: %v", err)
	}
	_, nobody := refused(try("nothing"))
	if _, text := refused(try("theirs")); text == "" || text != nobody {
		t.Errorf("the network of a neighbor: %q, and one that is not there: %q", text, nobody)
	}
	s.network("full", "v1", "10.0.6.0/29", 17)
	for i, address := range []string{"10.0.6.2", "10.0.6.3", "10.0.6.4"} {
		full, err := fieldOf(t.Context(), s.Kit, "v1", "full")
		if err != nil || full.room() != nil {
			t.Errorf("with %d guests: %v, %v", i, err, full.room())
		}
		s.gives("full", "v1", address, fmt.Sprintf("BC:24:11:00:06:%02d", i), 300+i)
	}
	s.gives("full", "v1", "10.0.6.5", "BC:24:11:00:06:05", 305)
	if full, err := fieldOf(t.Context(), s.Kit, "v1", "full"); err != nil {
		t.Error(err)
	} else if status, _ := refused(full.room()); status != http.StatusBadRequest {
		t.Error("a balancer gets a network with one free address")
	}
	s.network("named", "v1", "10.0.5.0/29", 18)
	s.exec(`UPDATE vdc_subnets SET dns_servers = '10.0.5.2, 10.0.5.3,192.0.2.53, 10.0.5.4' WHERE vnet_id = 'named'`)
	s.gives("named", "v1", "10.0.5.4", "BC:24:11:00:05:04", 304)
	if named, err := fieldOf(t.Context(), s.Kit, "v1", "named"); err != nil || named.room() != nil {
		t.Errorf("a network with two addresses beside its name servers: %v, %v", err, named.room())
	}
	s.gives("named", "v1", "10.0.5.5", "BC:24:11:00:05:05", 305)
	if named, err := fieldOf(t.Context(), s.Kit, "v1", "named"); err != nil {
		t.Error(err)
	} else if status, _ := refused(named.room()); status != http.StatusBadRequest {
		t.Error("a balancer would get the address of a name server")
	}
	for _, name := range []string{"small", "local", "around", "unmanaged", "bare", "same", "", "' OR true --"} {
		if status, text := refused(try(name)); status != http.StatusBadRequest || text == "" {
			t.Errorf("the network %q is taken: %d %s", name, status, text)
		}
	}
}

// What was right when somebody saved it can be wrong when the file is built.
func TestTargetsNow(t *testing.T) {
	s := newStage(t)
	l := httpListener()
	l.Targets = []target{{ID: 1, VMID: 105, MAC: webMAC, Address: ip("10.0.0.99"), Port: 80, Weight: 1}, {ID: 2, Address: ip("10.0.0.12"), Port: 80, Weight: 1}}
	now := func() (out []string) {
		t.Helper()
		f, err := fieldOf(t.Context(), s.Kit, "v1", "front")
		if err != nil {
			t.Fatal(err)
		}
		found, err := f.now(t.Context(), []listener{l})
		if err != nil {
			t.Fatal(err)
		}
		if l.Targets[0].Address != ip("10.0.0.99") {
			t.Error("what is stored was changed")
		}
		for _, one := range found[0].Targets {
			out = append(out, one.Address.String())
		}
		return out
	}
	is := func(when string, want ...string) {
		t.Helper()
		if got := now(); len(got) != len(want) || len(got) > 0 && got[0] != want[0] || len(got) > 1 && got[1] != want[1] {
			t.Errorf("%s: %v, want %v", when, got, want)
		}
	}
	is("the guest has another address", "10.0.0.11", "10.0.0.12")
	s.exec(`UPDATE vdc_ipam_allocations SET ip = '10.0.0.44', ip_int = 167772204 WHERE vmid = 105`)
	is("it got a new one", "10.0.0.44", "10.0.0.12")
	s.lab.Change(105, func(g *lab.Guest) { g.Config["net0"] = "virtio=" + webMAC + ",bridge=back" })
	is("its card is elsewhere", "10.0.0.12")
	s.lab.Power("pve1", false)
	is("its node is off", "10.0.0.44", "10.0.0.12")
	s.lab.Power("pve1", true)
	s.machine(105, "vdc-beta-two", "front", webMAC)
	is("it left the vDC", "10.0.0.12")
	s.machine(105, "vdc-acme-shop", "front", "BC:24:11:00:0B:BB")
	is("its number has another guest", "10.0.0.12")
	s.lab.Drop(105)
	is("it is gone", "10.0.0.12")
	s.gives("front", "v1", "10.0.0.12", "BC:24:11:00:0C:CC", 0)
	is("the typed address is that of a balancer")

	s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if path == "/cluster/resources" {
			return &lab.Trouble{Away: true}
		}
		return nil
	}
	if _, err := fieldOf(t.Context(), s.Kit, "v1", "front"); err == nil {
		t.Error("a cluster that does not answer has no guests")
	}
}

// Clients are sent to a target by its number, so a number never stands for another one.
func TestNumbers(t *testing.T) {
	old := []listener{tcpListener()} // with the targets 3 and 7, and 8 as the next number
	old[0].Targets[0].VMID, old[0].Targets[0].MAC = 105, webMAC
	next := func(change func(*listener)) (listener, error) {
		l := tcpListener()
		l.Targets[0].VMID, l.Next = 105, 1
		l.Targets[0].MAC = "typed in by somebody"
		change(&l)
		all := []listener{l}
		err := keepNumbers(old, all)
		return all[0], err
	}
	numbers := func(l listener) (out []int) {
		for _, t := range l.Targets {
			out = append(out, t.ID)
		}
		return append(out, l.Next)
	}
	for name, test := range map[string]struct {
		change func(*listener)
		want   []int
	}{
		"nothing changed":       {func(*listener) {}, []int{3, 7, 8}},
		"another port":          {func(l *listener) { l.Port, l.Targets[1].Port = 1, 2 }, []int{3, 7, 8}},
		"one more":              {func(l *listener) { l.Targets = append(l.Targets, target{Address: ip("10.0.0.13")}) }, []int{3, 7, 8, 9}},
		"one less":              {func(l *listener) { l.Targets = l.Targets[:1] }, []int{3, 8}},
		"the other way round":   {func(l *listener) { l.Targets[0], l.Targets[1] = l.Targets[1], l.Targets[0] }, []int{7, 3, 8}},
		"another guest":         {func(l *listener) { l.Targets[0].VMID = 107 }, []int{8, 7, 9}},
		"another address":       {func(l *listener) { l.Targets[1].Address = ip("10.0.0.99") }, []int{3, 8, 9}},
		"a guest by an address": {func(l *listener) { l.Targets[0].VMID = 0 }, []int{8, 7, 9}},
		"none and new again":    {func(l *listener) { l.Targets = []target{{VMID: 105}} }, []int{8, 9}},
	} {
		l, err := next(test.change)
		if err != nil || !slices.Equal(numbers(l), test.want) {
			t.Errorf("%s: %v, want %v, %v", name, numbers(l), test.want, err)
		}
		for _, one := range l.Targets {
			if want := map[bool]string{true: webMAC}[one.ID == 3]; one.MAC != want {
				t.Errorf("%s: target %d has the card %q", name, one.ID, one.MAC)
			}
		}
	}
	for name, change := range map[string]func(*listener){
		"a listener nobody knows": func(l *listener) { l.ID = two },
		"a target nobody knows":   func(l *listener) { l.Targets[0].ID = 4 },
		"a number twice":          func(l *listener) { l.Targets[1].ID = 3; l.Targets[1].VMID = 105 },
		"a number below zero":     func(l *listener) { l.Targets[1].ID = -1 },
	} {
		if l, err := next(change); err == nil {
			t.Errorf("%s: %v", name, numbers(l))
		}
	}
	fresh := []listener{httpListener()}
	fresh[0].ID, fresh[0].Targets[0].ID, fresh[0].Next = "", 0, 77
	if err := keepNumbers(old, fresh); err != nil || identity(fresh[0].ID).word() == "" || !slices.Equal(numbers(fresh[0]), []int{1, 2}) {
		t.Errorf("a new listener: %+v, %v", fresh[0], err)
	}
}

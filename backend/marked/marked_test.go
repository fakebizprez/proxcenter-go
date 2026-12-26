package marked

import (
	"errors"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestMain(m *testing.M) {
	Every, Agile = 5*time.Millisecond, 20*time.Millisecond
	os.Exit(m.Run())
}

var mark = Mark{Copy, "plan1", "run1"}

func started(t *testing.T) (*api.Kit, *lab.Cluster, *lab.Vault, Machine) {
	t.Helper()
	k, vault := apitest.New(t), &lab.Vault{}
	c := lab.New(t, "pve1", map[string]*lab.Vault{"vault": vault})
	apitest.Connect(t, k, "c", c.URL, lab.Token)
	conn, err := k.Loader.PVE(t.Context(), proxmox.System(authz.DefaultTenant), "c")
	if err != nil {
		t.Fatal(err)
	}
	return k, c, vault, Machine{Conn: conn, Kind: "qemu", Node: "pve1", Number: 9000, Mark: mark}
}

func config(notes string) map[string]any {
	return map[string]any{"name": "web", "description": notes, "scsi0": "disks:vm-9000-disk-0,size=4G"}
}

func TestRemove(t *testing.T) {
	k, c, _, m := started(t)
	ours := mark.Notes("Leave it.", "")
	for name, tc := range map[string]struct {
		guest   lab.Guest
		mayStop bool
		trouble lab.Trouble
		foreign bool
		why     string // "" when it is gone
	}{
		"ours":                      {guest: lab.Guest{Kind: "qemu", Config: config(ours)}},
		"no mark":                   {guest: lab.Guest{Kind: "qemu", Config: config("my notes")}, foreign: true, why: "mark"},
		"the mark of another run":   {guest: lab.Guest{Kind: "qemu", Config: config(Mark{Copy, "plan1", "run2"}.Notes("", ""))}, foreign: true, why: "mark"},
		"the mark of another plan":  {guest: lab.Guest{Kind: "qemu", Config: config(Mark{Copy, "plan2", "run1"}.Notes("", ""))}, foreign: true, why: "mark"},
		"the mark of another kind":  {guest: lab.Guest{Kind: "qemu", Config: config(Mark{Drill, "plan1", "run1"}.Notes("", ""))}, foreign: true, why: "mark"},
		"the mark further down":     {guest: lab.Guest{Kind: "qemu", Config: config("my notes\n" + ours)}, foreign: true, why: "mark"},
		"a foreign one may stop":    {guest: lab.Guest{Kind: "qemu", Status: "running", Config: config("my notes")}, mayStop: true, foreign: true, why: "mark"},
		"it runs":                   {guest: lab.Guest{Kind: "qemu", Status: "running", Config: config(ours)}, why: "running"},
		"it runs and may stop":      {guest: lab.Guest{Kind: "qemu", Status: "running", Config: config(ours)}, mayStop: true},
		"locked":                    {guest: lab.Guest{Kind: "qemu", Config: map[string]any{"description": ours, "lock": "backup"}}, why: "locked"},
		"still being made":          {guest: lab.Guest{Kind: "qemu", Config: map[string]any{"lock": "create"}}, why: "being made"},
		"protected by a person":     {guest: lab.Guest{Kind: "qemu", Config: map[string]any{"description": ours, "protection": 1}}, why: "protection"},
		"the answer is lost":        {guest: lab.Guest{Kind: "qemu", Config: config(ours)}, trouble: lab.Trouble{Lost: true}},
		"the request does not come": {guest: lab.Guest{Kind: "qemu", Config: config(ours)}, trouble: lab.Trouble{Away: true}, why: "closed"},
		"the deletion fails":        {guest: lab.Guest{Kind: "qemu", Config: config(ours)}, trouble: lab.Trouble{Exit: "storage is away"}, why: "storage is away"},
	} {
		c.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
			if method == "DELETE" {
				return &tc.trouble
			}
			return nil
		}
		c.Put(9000, tc.guest)
		c.Changes()
		own := m
		err := own.Remove(t.Context(), k.Proxmox, tc.mayStop)
		if (err == nil) != (tc.why == "") || err != nil && !strings.Contains(err.Error(), tc.why) || errors.Is(err, ErrForeign) != tc.foreign {
			t.Errorf("%s: %v", name, err)
		}
		if gone := c.Guest(9000) == nil; gone != (tc.why == "") {
			t.Errorf("%s: gone is %v", name, gone)
		}
		if changes := c.Changes(); tc.foreign && len(changes) > 0 {
			t.Errorf("%s: a foreign machine is changed: %q", name, changes)
		}
	}
	// One that is not there needs nothing.
	c.Drop(9000)
	if err := m.Remove(t.Context(), k.Proxmox, false); err != nil {
		t.Errorf("a machine that is gone: %v", err)
	}
	// Proxmox refuses what somebody put under high availability.
	c.Trouble = nil
	c.Put(9000, lab.Guest{Kind: "qemu", Config: config(ours)})
	c.HA("vm:9000", "stopped")
	if err := m.Remove(t.Context(), k.Proxmox, false); err == nil || c.Guest(9000) == nil {
		t.Errorf("under high availability: %v", err)
	}
}

// Somebody can copy the notes of a machine to another one. Its name and its identity are
// compared too, once they are known.
// A machine that is about to go is switched off at once, and no other one.
func TestStop(t *testing.T) {
	k, c, _, m := started(t)
	ours := mark.Notes("Leave it.", "")
	for name, tt := range map[string]struct {
		notes, status, want string
		foreign             bool
		trouble             *lab.Trouble
	}{
		"ours":               {ours, "running", "stopped", false, nil},
		"off already":        {ours, "stopped", "stopped", false, nil},
		"another one":        {"my notes", "running", "running", true, nil},
		"the answer is lost": {ours, "running", "stopped", false, &lab.Trouble{Lost: true}},
	} {
		c.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
			if method == "POST" {
				return tt.trouble
			}
			return nil
		}
		c.Put(9000, lab.Guest{Kind: "qemu", Status: tt.status, Stubborn: true, Config: config(tt.notes)})
		own := m
		if err := own.Stop(t.Context(), k.Proxmox); errors.Is(err, ErrForeign) != tt.foreign || !tt.foreign && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got := c.Guest(9000).Status; got != tt.want {
			t.Errorf("%s: it is %s", name, got)
		}
	}
	c.Trouble = nil
	c.Drop(9000)
	if err := m.Stop(t.Context(), k.Proxmox); err != nil {
		t.Errorf("one that is gone: %v", err)
	}
}

func TestIdentityToo(t *testing.T) {
	k, c, _, m := started(t)
	m.Name, m.Identity = "ours", "AA-1"
	config := func(name, uuid string) map[string]any {
		return map[string]any{"name": name, "smbios1": "uuid=" + uuid, "description": m.Mark.Line()}
	}
	for name, one := range map[string]struct {
		config  map[string]any
		foreign bool
	}{
		"ours":            {config("ours", "aa-1"), false},
		"another name":    {config("theirs", "aa-1"), true},
		"another machine": {config("ours", "bb-2"), true},
		"no identity":     {map[string]any{"name": "ours", "description": m.Mark.Line()}, true},
	} {
		c.Put(9000, lab.Guest{Kind: "qemu", Config: one.config})
		own := m
		if err := own.Remove(t.Context(), k.Proxmox, false); errors.Is(err, ErrForeign) != one.foreign || (c.Guest(9000) == nil) == one.foreign {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRestore(t *testing.T) {
	k, c, vault, m := started(t)
	saved := map[string]any{"name": "web", "description": "old", "onboot": 1, "protection": 1, "tags": "prod", "scsi0": "old:vm-100-disk-0,size=4G", "ide2": "local:iso/debian.iso,media=cdrom", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr5"}
	vault.Add(lab.Archive{Kind: "qemu", VMID: 100, Name: "backup/a", Config: saved})
	vault.Add(lab.Archive{Kind: "lxc", VMID: 200, Name: "backup/ct", Config: map[string]any{"hostname": "dns", "rootfs": "old:200/vm.raw,size=8G", "onboot": 1}})
	make := func(kind string, trouble func(tries int) *lab.Trouble) (Machine, []int, bool, error) {
		own, tries := m, 0
		own.Kind = kind
		c.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
			if method != "POST" || !strings.HasSuffix(path, "/"+kind) {
				return nil
			}
			tries++
			return trouble(tries)
		}
		archive := map[string]string{"qemu": "vault:backup/a", "lxc": "vault:backup/ct"}[kind]
		var numbers []int
		task, made, err := own.Make(t.Context(), k.Proxmox, 9000, RestoreTask(kind), 0, func(n int) error { numbers = append(numbers, n); return nil }, func() (string, error) {
			return own.Restore(t.Context(), k.Proxmox, Restoration{Archive: archive, Storage: "disks", Notes: mark.Notes("A copy.", "old"), Tags: mark.TagsWith("prod")})
		})
		if err == nil {
			err = Wait(t.Context(), k.Proxmox, own.Conn, own.Node, task)
		}
		return own, numbers, made, err
	}
	none := func(int) *lab.Trouble { return nil }

	c.Put(9000, lab.Guest{Kind: "qemu", Config: config("somebody else's")})
	own, numbers, made, err := make("qemu", none)
	if err != nil || !made || !slices.Equal(numbers, []int{9001}) {
		t.Fatalf("a restore: %v %v %v", numbers, made, err)
	}
	if err := own.Calm(t.Context(), k.Proxmox); err != nil {
		t.Fatal(err)
	}
	g := c.Guest(9001)
	if g.Status != "stopped" || g.Config["onboot"] != "0" || g.Config["protection"] != "0" || g.Config["tags"] != "proxcenter-copy;prod" || g.Config["ide2"] != "none,media=cdrom" || !mark.On(g.Config["description"]) || !strings.HasSuffix(g.Config["description"].(string), "old") {
		t.Errorf("the copy is %+v", g)
	}
	if own, _, _, err := make("lxc", none); err != nil || own.Calm(t.Context(), k.Proxmox) != nil || c.Guest(own.Number).Config["onboot"] != "0" {
		t.Errorf("a container: %v", err)
	}
	// The number is taken between the look and the request.
	if own, numbers, _, err := make("qemu", func(try int) *lab.Trouble {
		if try == 1 {
			return &lab.Trouble{Status: 500, Message: "unable to restore VM 9003 - VM 9003 already exists on node 'pve1'"}
		}
		return nil
	}); err != nil || own.Number != 9004 || !slices.Equal(numbers, []int{9003, 9004}) {
		t.Errorf("a number that is taken: %v %v", numbers, err)
	}
	// The answer is lost, and the task is found.
	if own, _, made, err := make("qemu", func(int) *lab.Trouble { return &lab.Trouble{Lost: true} }); err != nil || !made || c.Guest(own.Number) == nil {
		t.Errorf("a lost answer: %v %v", made, err)
	}
	// Nobody knows, so it may have been made.
	if _, _, made, err := make("qemu", func(int) *lab.Trouble { return &lab.Trouble{Away: true} }); err == nil || !made {
		t.Errorf("a lost request: %v %v", made, err)
	}
	if _, _, made, err := make("qemu", func(int) *lab.Trouble { return &lab.Trouble{Status: 403, Message: "no"} }); err == nil || made {
		t.Errorf("a refusal: %v %v", made, err)
	}
	if _, _, made, err := make("qemu", func(int) *lab.Trouble { return &lab.Trouble{Exit: "no space left"} }); err == nil || !made || !strings.Contains(err.Error(), "no space left") {
		t.Errorf("a restore that fails: %v %v", made, err)
	}
}

func TestProve(t *testing.T) {
	k, c, _, m := started(t)
	for name, tc := range map[string]struct {
		agent               any
		silent, dies        bool
		proof, note, failed string
	}{
		"the agent answers":        {agent: "1,fstrim_cloned_disks=1", proof: Agent},
		"the agent is named":       {agent: "enabled=1", proof: Agent},
		"the agent is silent":      {agent: "1", silent: true, proof: Ran, note: "did not answer"},
		"no agent":                 {proof: Ran},
		"the agent is off":         {agent: "0", proof: Ran},
		"it stops":                 {dies: true, failed: "stopped by itself"},
		"it stops despite the bit": {agent: "1", dies: true, failed: "stopped by itself"},
	} {
		settings := config(mark.Notes("", ""))
		if tc.agent != nil {
			settings["agent"] = tc.agent
		}
		c.Put(9000, lab.Guest{Kind: "qemu", Config: settings, Silent: tc.silent, Dies: tc.dies})
		_ = m.Start(t.Context(), k.Proxmox)
		proof, note, err := m.Prove(t.Context(), k.Proxmox, 20*time.Millisecond)
		if proof != tc.proof || (note == "") != (tc.note == "") || (err == nil) != (tc.failed == "") || err != nil && !strings.Contains(err.Error(), tc.failed) {
			t.Errorf("%s: %q %q %v", name, proof, note, err)
		}
	}
}

func TestMissing(t *testing.T) {
	vm := Missing("qemu", map[string]any{"scsi0": "a:1,size=4G", "scsi1": "a:2,backup=0", "ide2": "local:iso/a.iso,media=cdrom", "hostpci0": "0000:01:00", "usb0": "spice", "usb1": "host=1:2", "scsihw": "virtio-scsi-single"})
	if len(vm) != 3 || !strings.Contains(vm[0], "hostpci0") || !strings.Contains(vm[1], "scsi1") || !strings.Contains(vm[2], "usb1") {
		t.Errorf("a machine lacks %q", vm)
	}
	ct := Missing("lxc", map[string]any{"rootfs": "a:1", "mp0": "/srv/data,mp=/data", "mp1": "a:2,mp=/db", "mp2": "a:3,mp=/ok,backup=1"})
	if len(ct) != 2 || !strings.Contains(ct[0], "/srv/data") || !strings.Contains(ct[1], "/db") {
		t.Errorf("a container lacks %q", ct)
	}
}

func TestRewire(t *testing.T) {
	form := Rewire(map[string]any{"net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=5,firewall=1", "net1": "virtio=BC:24:11:00:00:02,bridge=vmbr1", "name": "x"}, func(b string) (string, int) {
		return map[string]string{"vmbr0": "vmbr7"}[b], 9
	})
	if len(form) != 1 || form[0] != [2]string{"net0", "virtio=BC:24:11:00:00:01,bridge=vmbr7,firewall=1,tag=9"} {
		t.Errorf("the cards become %q", form)
	}
}

func TestNotes(t *testing.T) {
	long := strings.Repeat("ä", 7990)
	if n := mark.Notes("A copy.", long); !mark.On(n) || strings.Contains(n, long) || len([]rune(n)) > 8192 {
		t.Error("long notes are not left out")
	}
	if (Mark{Kind: Copy}).On((Mark{Kind: Copy}).Line()) {
		t.Error("an empty mark matches")
	}
}

func TestOf(t *testing.T) {
	want := Mark{Template, "p-1", "r 2"}
	if got, is := Of("\n" + want.Notes("x", "y") + "\n"); !is || got != want {
		t.Errorf("%+v, %t", got, is)
	}
	for _, notes := range []any{nil, 1, "", "my notes", "proxcenter-copy", "proxcenter-copy plan=1", "copy plan=1 run=2", "x\n" + want.Line(), "proxcenter-copy plan= run=2"} {
		if got, is := Of(notes); is {
			t.Errorf("%q has the mark %+v", notes, got)
		}
	}
}

func TestIdentity(t *testing.T) {
	one := map[string]any{"net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:0A", "net1": "name=eth1,hwaddr=BC:24:11:00:00:0B"}
	for _, tc := range []struct {
		name          string
		before, after map[string]any
		same          bool
	}{
		{"a machine", map[string]any{"smbios1": "uuid=AAAA,serial=1"}, map[string]any{"smbios1": "uuid=aaaa"}, true},
		{"another machine", map[string]any{"smbios1": "uuid=aaaa"}, map[string]any{"smbios1": "uuid=bbbb"}, false},
		{"a machine without one now", map[string]any{"smbios1": "uuid=aaaa"}, map[string]any{}, false},
		{"nothing to tell by", map[string]any{}, map[string]any{}, false},
		{"a container", one, one, true},
		{"a container with a new card", one, map[string]any{"net1": "hwaddr=bc:24:11:00:00:0b", "net2": "hwaddr=BC:24:11:00:00:0C"}, true},
		{"another container", one, map[string]any{"net0": "name=eth0,hwaddr=BC:24:11:00:00:0C"}, false},
		{"another container without cards", one, map[string]any{}, false},
		{"a container that never had cards", map[string]any{"hostname": "web"}, map[string]any{"hostname": "web"}, false},
	} {
		if got := Same(Identity(tc.before), Identity(tc.after)); got != tc.same {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// Options for QEMU and raw settings of LXC can lead to the node or a network.
func TestRaw(t *testing.T) {
	lxc := func(key, value string) map[string]any {
		return map[string]any{"lxc": []any{[]any{key, value}}}
	}
	for name, tc := range map[string]struct {
		config map[string]any
		tied   bool
	}{
		"nothing":            {map[string]any{"name": "web"}, false},
		"a folder of QEMU":   {map[string]any{"args": "-virtfs local,path=/srv/data,mount_tag=x"}, true},
		"empty options":      {map[string]any{"args": " "}, false},
		"a mount of LXC":     {lxc("lxc.mount.entry", "/srv/data srv none bind 0 0"), true},
		"a device of LXC":    {lxc("lxc.mount.entry", "/dev/net/tun dev/net/tun none bind 0 0"), false},
		"a network of LXC":   {lxc("lxc.net.0.type", "veth"), true},
		"a harmless setting": {lxc("lxc.cgroup2.cpu.weight", "50"), false},
	} {
		if got := Raw(tc.config); (got != "") != tc.tied {
			t.Errorf("%s: %q", name, got)
		}
	}
	k, c, _, m := started(t)
	c.Put(9000, lab.Guest{Kind: "qemu", Config: map[string]any{"description": mark.Notes("", ""), "args": "-netdev user,id=n"}})
	if _, err := m.Untie(t.Context(), k.Proxmox); err == nil || !strings.Contains(err.Error(), "not started") {
		t.Errorf("untied: %v", err)
	}
}

// A plan may give a guest more time to shut down than other changes get.
func TestSlowShutdown(t *testing.T) {
	k, c, _, m := started(t)
	defer func(d time.Duration) { shortTask = d }(shortTask)
	shortTask = 20 * time.Millisecond
	down := make(chan struct{})
	c.Put(9000, lab.Guest{Kind: "qemu", Status: "running", Config: config("")})
	c.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if strings.HasSuffix(path, "/status/shutdown") {
			return &lab.Trouble{Until: down}
		}
		return nil
	}
	time.AfterFunc(300*time.Millisecond, func() { close(down) })
	if err := m.ShutDown(t.Context(), k.Proxmox, time.Minute); err != nil {
		t.Errorf("it had time: %v", err)
	}
}

// Proxmox forgets the log of a task that is long over.
func TestForgottenTask(t *testing.T) {
	k, c, _, m := started(t)
	if runs, err := Runs(t.Context(), k.Proxmox, m.Conn, "pve1", "UPID:pve1:00000001:00000002:00000003:qmrestore:9000:root@pam:"); runs || err != nil {
		t.Errorf("a task that is forgotten: %v %v", runs, err)
	}
	c.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Away: true} }
	if _, err := Runs(t.Context(), k.Proxmox, m.Conn, "pve1", "UPID:pve1:00000001:00000002:00000003:qmrestore:9000:root@pam:"); err == nil {
		t.Error("a cluster that does not answer counts as an end")
	}
}

package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// signedIn returns a client on a server with one cluster, and its id.
func signedIn(t *testing.T) (*Client, *servertest.Cluster, string) {
	t.Helper()
	pve := servertest.NewCluster(t)
	c, ctx := trusted(t, servertest.Start(t)), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	a, err := Send[data[struct{ ID string }]](ctx, c, http.MethodPost, "/api/v1/connections", pve.Connection())
	if err != nil {
		t.Fatal(err)
	}
	return c, pve, a.Data.ID
}

func TestDetails(t *testing.T) {
	c, pve, id := signedIn(t)
	ctx, web := t.Context(), Ref{id, "qemu", "pve1", 100}
	if v, err := c.Config(ctx, web); err != nil || v["name"] != "web" {
		t.Errorf("configuration %v %v", v, err)
	}
	if v, err := c.Snapshots(ctx, web); err != nil || len(v) != 1 || v[0].Name != "before" || !bool(v[0].Memory) || v[0].Taken != 1766000000 {
		t.Errorf("snapshots %+v %v", v, err)
	}
	if v, err := c.GuestTasks(ctx, web); err != nil || len(v) != 1 || v[0].Status != "success" || v[0].Duration == "" {
		t.Errorf("tasks %+v %v", v, err)
	}
	if v, missing, err := c.Storages(ctx); err != nil || len(v) != 1 || v[0].Name != "local" || len(missing) > 0 {
		t.Errorf("storages %+v %v %v", v, missing, err)
	}
	if v, missing, err := c.Backups(ctx, web); err != nil || len(missing) > 0 || len(v) != 1 || v[0].Place() != "local on pve1" || v[0].Time != 1766002400 || !v[0].Protected || v[0].Comment != "weekly" {
		t.Errorf("backups %+v %v %v", v, missing, err)
	}
	running, err := c.Running(ctx)
	if err != nil || len(running) != 1 || running[0].Label != "Start VM" || running[0].Entity != "100" || running[0].Start.Unix() != 1766000000 {
		t.Fatalf("running %+v %v", running, err)
	}
	if v, err := c.Task(ctx, id, "pve1", running[0].ID); err != nil || v == nil || v.Exit != "OK" || len(v.Log) != 1 || v.Log[0].Text != "TASK OK" {
		t.Errorf("task %+v %v", v, err)
	}

	pve.Calls()
	if notice, err := c.Delete(ctx, Ref{id, "lxc", "pve2", 200}); err != nil || notice != "" {
		t.Errorf("deleted: %q %v", notice, err)
	}
	for _, err := range []error{c.TakeSnapshot(ctx, web, "now", "", true), c.RollBack(ctx, web, "before"), c.DeleteSnapshot(ctx, web, "before"), c.Power(ctx, web, Shutdown), c.BackUp(ctx, web, "local"), c.Change(ctx, web, map[string]any{"cores": 2}), c.Move(ctx, web, "pve2")} {
		if err != nil {
			t.Error(err)
		}
	}
	calls := strings.Join(pve.Calls(), "\n")
	for _, want := range []string{"/qemu/100/snapshot", "/snapshot/before/rollback", "DELETE", "/status/shutdown", "/nodes/pve1/vzdump", "/qemu/100/config", "/qemu/100/migrate", "/nodes/pve2/lxc/200\""} {
		if !strings.Contains(calls, want) {
			t.Errorf("%s was not asked for:\n%s", want, calls)
		}
	}
}

func TestCreate(t *testing.T) {
	c, pve, id := signedIn(t)
	ctx := t.Context()
	o, err := c.Offers(ctx, id, "pve1", "lxc")
	if err != nil || strings.Join(o.Disks, ",") != "local" || strings.Join(o.Sources, ",") != "local:vztmpl/debian-13.tar.zst" || strings.Join(o.Bridges, ",") != "vmbr0" || len(o.Missing) > 0 {
		t.Errorf("offer %+v %v", o, err)
	}
	pve.Calls()
	base := Plan{Cluster: id, Node: "pve1", Name: "new", Cores: 2, Memory: 2048, Disk: 32, Storage: "local", Bridge: "vmbr0"}
	machine, box, windows := base, base, base
	machine.Kind, machine.Source, machine.Start = "qemu", "local:iso/debian-13.iso", true
	box.Kind, box.Source, box.Password = "lxc", o.Sources[0], "hunter22"
	windows.Kind, windows.Windows = "qemu", true
	for _, p := range []Plan{machine, box, windows} {
		if made, err := c.Create(ctx, c.Once(nil), p); err != nil || made != 101 {
			t.Errorf("%+v: %d %v", p, made, err)
		}
	}
	if made, err := c.Clone(ctx, c.Once(nil), Ref{id, "qemu", "pve1", 100}, "copy", true); err != nil || made != 101 {
		t.Errorf("clone %d %v", made, err)
	}
	calls := strings.ReplaceAll(strings.Join(pve.Calls(), "\n"), `\"`, `"`)
	for _, want := range []string{
		`"scsi0":"local:32"`, `"ide2":"local:iso/debian-13.iso,media=cdrom"`, `"boot":"order=scsi0;ide2"`, `"start":1`, `"net0":"virtio,bridge=vmbr0"`,
		`"rootfs":"local:32"`, `"unprivileged":1`, `"ostemplate":"local:vztmpl/debian-13.tar.zst"`,
		`"sata0":"local:32"`, `"bios":"ovmf"`, `"boot":"order=sata0"`, `"newid":["101"]`, `"full":["1"]`,
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("%s was not sent:\n%s", want, calls)
		}
	}
}

func TestNode(t *testing.T) {
	c, pve, id := signedIn(t)
	ctx := t.Context()
	if v, warning, err := c.Updates(ctx, id, "pve1"); err != nil || warning != "" || len(v) != 1 || v[0].Name != "pve-manager" || v[0].New != "9.1.4" {
		t.Errorf("updates %+v %q %v", v, warning, err)
	}
	if v, err := c.Cards(ctx, id, "pve1"); err != nil || len(v) != 2 || v[0].Up() {
		t.Errorf("cards %+v %v", v, err)
	}
	if v, err := c.DisksOf(ctx, id, "pve1"); err != nil || len(v) != 1 || v[0].Left() != "97 %" || v[0].Health != "PASSED" {
		t.Errorf("disks %+v %v", v, err)
	}
	if on, err := c.Resting(ctx, id, "pve1"); err != nil || on {
		t.Errorf("maintenance %v %v", on, err)
	}
	pve.Calls()
	if v, err := c.Log(ctx, id, "pve1", "pveproxy", time.Hour); err != nil || strings.Join(v, ",") != "second line,first line" {
		t.Errorf("log %q %v", v, err)
	}
	if err := c.PowerNode(ctx, id, "pve1", "reboot"); err != nil {
		t.Error(err)
	}
	calls := strings.Join(pve.Calls(), "\n")
	// The clock of the node says 21:00.
	for _, want := range []string{`"since":["2025-12-17 20:00:00"]`, `"service":["pveproxy"]`, `"command":["reboot"]`} {
		if !strings.Contains(calls, want) {
			t.Errorf("%s was not sent:\n%s", want, calls)
		}
	}
	if err := c.PowerNode(ctx, id, "pve1", "halt"); err == nil {
		t.Error("an unknown command was accepted")
	}
}

func TestCeph(t *testing.T) {
	c, pve, id := signedIn(t)
	ctx := t.Context()
	v, err := c.Ceph(ctx, id)
	if err != nil || v == nil || v.Health.Status != "HEALTH_WARN" || len(v.Health.Checks) != 1 || v.OSDs.Up != 1 || len(v.OSDs.List) != 2 || v.Pools.List[0].Name != "vms" {
		t.Fatalf("ceph %+v %v", v, err)
	}
	first, second := v.OSDs.List[0], v.OSDs.List[1]
	if first.Node != "pve1" || !first.Up || second.Up || !second.In {
		t.Errorf("disks %+v", v.OSDs.List)
	}
	if set, err := c.CephFlags(ctx, id); err != nil || strings.Join(set, ",") != "nobackfill" {
		t.Errorf("flags %q %v", set, err)
	}
	pve.Calls()
	for _, err := range []error{c.SetCephFlag(ctx, id, "noout", true), c.ActOnOSD(ctx, id, first, "deep-scrub", false), c.RunCephService(ctx, id, "pve1", second.Name, "start", false)} {
		if err != nil {
			t.Error(err)
		}
	}
	calls := strings.Join(pve.Calls(), "\n")
	for _, want := range []string{`"value":["1"]`, `"deep":["1"]`, `"service":["osd.1"]`} {
		if !strings.Contains(calls, want) {
			t.Errorf("%s was not sent:\n%s", want, calls)
		}
	}
	// Ceph says that data would become unreachable.
	for _, err := range []error{c.ActOnOSD(ctx, id, first, "out", false), c.RunCephService(ctx, id, "pve1", first.Name, "stop", false)} {
		if err == nil || !strings.Contains(err.Error(), "3 PG(s) offline") {
			t.Errorf("an unsafe change: %v", err)
		}
	}
	if calls := strings.Join(pve.Calls(), "\n"); strings.Contains(calls, "ceph/stop") || strings.Contains(calls, "osd/0/out") {
		t.Errorf("sent anyway:\n%s", calls)
	}
	for _, node := range []string{"pve1", "pve2"} {
		pve.Answer("GET /nodes/"+node+"/ceph/status", harness.PVERefusal{Status: 500, Message: "binary not installed: /usr/bin/ceph-mon"})
	}
	if v, err := c.Ceph(ctx, id); err != nil || v != nil {
		t.Errorf("a cluster without Ceph: %+v %v", v, err)
	}
}

func TestNetworks(t *testing.T) {
	c, pve, id := signedIn(t)
	ctx := t.Context()
	v, err := c.Networks(ctx, id)
	if err != nil || len(v.Zones) != 2 || len(v.VNets) != 1 || !v.Waiting {
		t.Fatalf("networks %+v %v", v, err)
	}
	// What waits is laid over what is there.
	zone, vnet := v.Zones[1], v.VNets[0]
	if zone.ID != "lab" || zone.DHCP != "dnsmasq" || zone.Waits() != "will be made" || vnet.Alias != "Staff" || vnet.Aware != "" || vnet.Tag != "20" || vnet.Waits() != "will be changed" {
		t.Errorf("zone %+v, network %+v", zone, vnet)
	}
	subnets, err := c.Subnets(ctx, id, "staff")
	if err != nil || len(subnets) != 1 || subnets[0].DHCP() != "10.20.0.100-10.20.0.200" || !subnets[0].SNAT {
		t.Fatalf("subnets %+v %v", subnets, err)
	}
	pve.Calls()
	subnet := subnets[0]
	subnet.SNAT = false
	vnet.Tag = "21"
	for name, err := range map[string]error{
		"new zone":      c.SaveZone(ctx, id, true, Zone{ID: "wide", Type: "vxlan", Peers: "10.0.0.1, 10.0.0.2"}),
		"zone":          c.SaveZone(ctx, id, false, Zone{ID: "office", Type: "vlan", Bridge: "vmbr1"}),
		"new network":   c.SaveVNet(ctx, id, true, VNet{ID: "guests", Zone: "office", Tag: "30"}),
		"network":       c.SaveVNet(ctx, id, false, vnet),
		"new subnet":    c.SaveSubnet(ctx, id, "staff", true, Subnet{CIDR: "10.30.0.0/24"}, "10.30.0.5-10.30.0.9, 10.30.0.20-10.30.0.29"),
		"subnet":        c.SaveSubnet(ctx, id, "staff", false, subnet, ""),
		"subnet delete": c.DeleteSubnet(ctx, id, "staff", subnet.ID),
		"delete":        c.DeleteVNet(ctx, id, "staff"),
		"zone delete":   c.DeleteZone(ctx, id, "office"),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	calls := strings.Join(pve.Calls(), "\n")
	for _, want := range []string{`"peers":["10.0.0.1,10.0.0.2"]`, `"bridge":["vmbr1"]`, `"tag":["30"]`, `"tag":["21"]`, `"start-address=10.30.0.20,end-address=10.30.0.29"`, `"delete":["snat,dhcp-range,dnszoneprefix"]`} {
		if !strings.Contains(calls, want) {
			t.Errorf("%s was not sent:\n%s", want, calls)
		}
	}
}

// An apply takes what others put aside too, so it needs the list that a person has
// seen, and does nothing for another one.
func TestApplyNetworks(t *testing.T) {
	c, _, _ := signedIn(t)
	ctx, pve := t.Context(), lab.New(t, "pve1", nil)
	pve.AddNode("pve2")
	type row = map[string]any
	pve.Stage("zones", "office", row{"type": "vlan", "bridge": "vmbr0", "mtu": 1400})
	pve.Settle()
	made, err := Send[data[struct{ ID string }]](ctx, c, http.MethodPost, "/api/v1/connections", pve.Connection("real"))
	if err != nil {
		t.Fatal(err)
	}
	id := made.Data.ID
	pve.Stage("zones", "office", row{"bridge": "vmbr1", "mtu": nil})
	pve.Stage("vnets", "staff", row{"type": "vnet", "zone": "office", "tag": 20})
	pve.Stage("subnets", "office-10.20.0.0-24", row{"type": "subnet", "vnet": "staff"})
	pve.Cards("pve2", "+iface vmbr7")
	pve.Changes()

	seen, err := c.NetworkChanges(ctx, id)
	if err != nil || seen.Digest == "" || len(seen.Silent) != 0 {
		t.Fatalf("%+v, %v", seen, err)
	}
	var said []string
	for _, v := range seen.Changes {
		said = append(said, strings.Join(append([]string{v.Title()}, v.Details()...), "; "))
	}
	if want := []string{"The zone “office” will be changed; bridge: vmbr0 → vmbr1; mtu: 1400 → none", "The VNet “staff” will be made; tag: 20; type: vnet; zone: office",
		"The subnet “office-10.20.0.0-24” in “staff” will be made; type: subnet", "The network of the node “pve2” will be changed"}; !slices.Equal(said, want) {
		t.Fatalf("\n got %q\nwant %q", said, want)
	}
	if v := seen.Changes[3]; !strings.Contains(v.Diff, "vmbr7") {
		t.Errorf("the node: %+v", v)
	}

	var unseen *Unseen
	if err := c.ApplyNetworks(ctx, id, ""); !errors.As(err, &unseen) || !reflect.DeepEqual(unseen.NetworkChanges, seen) {
		t.Errorf("a list nobody has seen: %v", err)
	}
	pve.Cards("pve2", "")
	if err := c.ApplyNetworks(ctx, id, seen.Digest); !errors.As(err, &unseen) || len(unseen.Changes) != 3 || unseen.Digest == seen.Digest {
		t.Errorf("a list that has changed: %v", err)
	}
	if got := pve.Changes(); len(got) != 0 {
		t.Errorf("sent %q", got)
	}
	if err := c.ApplyNetworks(ctx, id, unseen.Digest); err != nil {
		t.Errorf("the list that was seen: %v", err)
	}
	if seen, err := c.NetworkChanges(ctx, id); err != nil || len(seen.Changes) != 0 || seen.Digest != "" {
		t.Errorf("afterwards: %+v, %v", seen, err)
	}
	// Nothing waits, so nobody has to see anything.
	if err := c.ApplyNetworks(ctx, id, ""); err != nil {
		t.Errorf("nothing waits: %v", err)
	}
	if got := pve.Changes(); !slices.Equal(got, []string{"PUT /cluster/sdn", "PUT /cluster/sdn"}) {
		t.Errorf("sent %q", got)
	}
	pve.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
		if method == http.MethodPut {
			return &lab.Trouble{Status: 403, Message: "Permission check failed"}
		}
		return nil
	}
	if err := c.ApplyNetworks(ctx, id, ""); err == nil || errors.As(err, &unseen) || !strings.Contains(err.Error(), "Permission check failed") {
		t.Errorf("Proxmox refuses: %v", err)
	}
}

func TestAlertRules(t *testing.T) {
	c, _, id := signedIn(t)
	ctx := t.Context()
	rule := AlertRule{Name: "Busy", On: true, Metric: "cpu", Operator: "gt", Threshold: 90, Minutes: 5, Severity: "warning", Scope: "node", Target: id + "/pve1"}
	if err := c.SaveAlertRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	all, err := c.AlertRules(ctx)
	if err != nil || len(all) != 1 || all[0].ID == "" {
		t.Fatalf("rules %+v %v", all, err)
	}
	if rule.ID = all[0].ID; all[0] != rule {
		t.Errorf("stored %+v", all[0])
	}
	rule.On, rule.Scope, rule.Target = false, "all", ""
	if err := c.SaveAlertRule(ctx, rule); err != nil {
		t.Error(err)
	}
	if all, err := c.AlertRules(ctx); err != nil || len(all) != 1 || all[0] != rule {
		t.Errorf("changed %+v %v", all, err)
	}
	if err := c.DeleteAlertRule(ctx, rule.ID); err != nil {
		t.Error(err)
	}
	for _, long := range []string{"1h", "indefinite"} {
		if err := c.Mute(ctx, "print "+long, long, "work"); err != nil {
			t.Error(err)
		}
	}
	quiet, err := c.Silences(ctx)
	// Both may be from the same millisecond, so their order is not fixed.
	slices.SortFunc(quiet, func(a, b Silence) int { return strings.Compare(b.Fingerprint, a.Fingerprint) })
	if err != nil || len(quiet) != 2 || quiet[0].Until != nil || quiet[1].Until == nil || quiet[1].Reason != "work" {
		t.Errorf("silences %+v %v", quiet, err)
	}
	if err := c.Unmute(ctx, "print 1h"); err != nil {
		t.Error(err)
	}

	m, err := c.Messages(ctx)
	if err != nil || m.Severity != "warning" || !m.Ended || m.HasPassword || m.Mail.Port != 587 {
		t.Errorf("messages %+v %v", m, err)
	}
	m.Mail.Host, m.Mail.User, m.Mail.Password = "mail.example.test", "ada", "pw"
	m.Hooks = []Hook{{Name: "Chat", URL: "http://127.0.0.1:1/secret"}}
	if err := c.SetMessages(ctx, m); err != nil {
		t.Fatal(err)
	}
	if m, err = c.Messages(ctx); err != nil || !m.HasPassword || m.Mail.Password != "" || len(m.Hooks) != 1 || m.Hooks[0].Host != "127.0.0.1:1" || m.Hooks[0].ID == "" {
		t.Errorf("messages %+v %v", m, err)
	}
	if tried, err := c.TryMessages(ctx); err != nil || len(tried) != 1 || tried[0].Name != "Chat" || tried[0].Error == "" {
		t.Errorf("tried %+v %v", tried, err)
	}
	if err := c.SetMessages(ctx, m); err != nil { // with nothing new
		t.Error(err)
	}
}

func TestRoles(t *testing.T) {
	c, _, _ := signedIn(t)
	ctx := t.Context()
	rights, err := c.Rights(ctx)
	if err != nil || len(rights) < 70 || rights[0].Category == "" {
		t.Fatalf("%d rights %v", len(rights), err)
	}
	find := func(name string) *Role {
		all, err := c.Roles(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if i := slices.IndexFunc(all, func(r Role) bool { return r.Name == name }); i >= 0 {
			return &all[i]
		}
		return nil
	}
	if err := c.SaveRole(ctx, "", "Watcher", "looks", []string{"vm.view"}); err != nil {
		t.Fatal(err)
	}
	r := find("Watcher")
	if r == nil || r.System || r.Description != "looks" || len(r.Rights) != 1 || r.Rights[0].ID != "vm.view" {
		t.Fatalf("role %+v", r)
	}
	if err := c.SaveRole(ctx, r.ID, "Watcher", "", []string{"node.view", "vm.view"}); err != nil {
		t.Error(err)
	}
	if r = find("Watcher"); r == nil || r.Description != "" || len(r.Rights) != 2 {
		t.Errorf("changed %+v", r)
	}
	if err := c.DeleteRole(ctx, r.ID); err != nil || find("Watcher") != nil {
		t.Errorf("delete %v", err)
	}
	if i := find("Operator"); i == nil || c.SaveRole(ctx, i.ID, "Operator", "", nil) == nil {
		t.Errorf("a built-in role was changed: %+v", i)
	}
}

func TestFirewall(t *testing.T) {
	c, pve, id := signedIn(t)
	ctx, w := t.Context(), Wall{Cluster: id}
	if o, err := c.WallOptions(ctx, w); err != nil || o["enable"] != "1" || o["policy_in"] != "" {
		t.Errorf("options %+v %v", o, err)
	}
	if g, err := c.Groups(ctx, id); err != nil || len(g) != 1 || g[0].Name != "webservers" {
		t.Errorf("groups %v %v", g, err)
	}
	rules, err := c.Rules(ctx, w)
	if err != nil || len(rules) != 2 || rules[0].Ports != "22" || rules[0].On != "1" || rules[1].On != "0" || rules[1].Macro != "HTTP" {
		t.Fatalf("rules %+v %v", rules, err)
	}
	pve.Calls()
	guest := Wall{Cluster: id, Guest: &Ref{id, "qemu", "pve1", 100}}
	for _, err := range []error{c.ChangeRule(ctx, w, rules[0], map[string]any{"dport": "2222"}), c.MoveRule(ctx, w, rules[0], 1), c.DeleteRule(ctx, w, rules[1]),
		c.AddRule(ctx, w, 0, Rule{Type: "in", Action: "DROP", On: "1", Source: "192.0.2.1"}, "abc"), c.SetWall(ctx, w, map[string]any{"policy_in": "DROP"}), c.SetWall(ctx, guest, map[string]any{"enable": 1})} {
		if err != nil {
			t.Error(err)
		}
	}
	calls := strings.Join(pve.Calls(), "\n")
	for _, want := range []string{`"digest":["abc"],"dport":["2222"]`, `"moveto":["2"]`, `"method":"DELETE","path":"/api2/json/cluster/firewall/rules/1","query":{"digest":["abc"]}`, `"source":["192.0.2.1"]`, `"policy_in":["DROP"]`, `/qemu/100/firewall/options`, `firewall=1`} {
		if !strings.Contains(calls, want) {
			t.Errorf("%s was not sent:\n%s", want, calls)
		}
	}
	// Nothing happens to a list that is not the one the user saw.
	old := rules[1]
	old.Digest = "older"
	if err := c.DeleteRule(ctx, w, old); err == nil || !strings.Contains(err.Error(), "changed in Proxmox") {
		t.Errorf("a rule of an older list: %v", err)
	}
	other := rules[1]
	other.Action = "ACCEPT"
	if err := c.DeleteRule(ctx, w, other); err == nil || !strings.Contains(err.Error(), "is not the one") {
		t.Errorf("another rule at the same place: %v", err)
	}
	if calls := strings.Join(pve.Calls(), "\n"); strings.Contains(calls, `"DELETE"`) {
		t.Errorf("a rule was deleted: %s", calls)
	}
}

func TestChanges(t *testing.T) {
	r := Rule{Type: "in", Action: "ACCEPT", On: "1", Ports: "22", Proto: "tcp"}
	if got := r.Changes(map[string]any{"type": "in", "action": "ACCEPT", "dport": "22", "comment": ""}); len(got) > 0 {
		t.Errorf("without a change: %v", got)
	}
	if got := r.Changes(map[string]any{"type": "in", "action": "DROP", "dport": "22"}); len(got) != 2 || got["type"] != "in" || got["action"] != "DROP" {
		t.Errorf("another action: %v", got)
	}
}

func TestJobs(t *testing.T) {
	c, pve, id := signedIn(t)
	ctx := t.Context()
	all, missing, err := c.Jobs(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("jobs %+v %v %v", all, missing, err)
	}
	j := all[0]
	if j.Cluster != id || j.ClusterName != "lab" || !j.Enabled || j.Selects != "include" || strings.Join(j.Guests, ",") != "100" || j.Keep["last"] != "3" || j.Keep["hourly"] != "1" || j.Next != 1798160400 {
		t.Errorf("job %+v", j)
	}
	if v, err := c.JobStorages(ctx, id); err != nil || strings.Join(v, ",") != "local" {
		t.Errorf("storages %v %v", v, err)
	}
	pve.Calls()
	for _, err := range []error{c.ChangeJob(ctx, j, map[string]any{"enabled": false}), c.RunJob(ctx, j), c.DeleteJob(ctx, j),
		c.AddJob(ctx, c.Once(nil), id, map[string]any{"storage": "local", "schedule": "02:30", "selectionMode": "all", "excludedVmids": []string{"100"}, "enabled": true, "keepDaily": "7"})} {
		if err != nil {
			t.Error(err)
		}
	}
	calls := strings.Join(pve.Calls(), "\n")
	for _, want := range []string{`"body":{"enabled":["0"]}`, `/nodes/pve1/vzdump`, `"method":"DELETE","path":"/api2/json/cluster/backup/nightly"`, `"exclude":["100"]`, `"prune-backups":["keep-daily=7"]`} {
		if !strings.Contains(calls, want) {
			t.Errorf("%s was not sent:\n%s", want, calls)
		}
	}
}

func TestKeep(t *testing.T) {
	for in, want := range map[string]Keep{`"keep-last=3,keep-daily=7"`: {"last": "3", "daily": "7"}, `{"keep-weekly":2}`: {"weekly": "2"}, `"keep-all=1"`: {"all": "1"}, `null`: nil} {
		var got struct{ K Keep }
		if err := json.Unmarshal([]byte(`{"K":`+in+`}`), &got); err != nil || !maps.Equal(got.K, want) {
			t.Errorf("%s: %v %v", in, got.K, err)
		}
	}
}

func TestConnections(t *testing.T) {
	c, _, id := signedIn(t)
	ctx, other := t.Context(), servertest.NewCluster(t)
	n := NewConnection{Name: "second", Kind: "pve", Address: other.URL, Token: harness.PVEToken}
	var no *Unconfirmed
	if err := c.Connect(ctx, n); !errors.As(err, &no) || no.Fingerprint == "" || no.Shown.Ends == "" {
		t.Fatalf("an unknown certificate gives %v", err)
	}
	if calls := other.Calls(); len(calls) > 0 {
		t.Errorf("the token went out before the certificate was confirmed: %q", calls)
	}
	wrong := n
	wrong.Confirmed = strings.Repeat("AB:", 31) + "AB"
	if err := c.Connect(ctx, wrong); !errors.As(err, &no) {
		t.Errorf("another fingerprint gives %v", err)
	}
	if calls := other.Calls(); len(calls) > 0 {
		t.Errorf("the token went out with another fingerprint: %q", calls)
	}
	n.Confirmed = no.Fingerprint
	if err := c.Connect(ctx, n); err != nil {
		t.Fatal(err)
	}
	all, err := c.Connections(ctx)
	if err != nil || len(all) != 2 || all[0].Name != "second" || all[0].Insecure || !all[1].Insecure || all[1].ID != id {
		t.Fatalf("connections %+v %v", all, err)
	}
	found, err := c.Check(ctx, all[0].ID)
	if err != nil || !slices.ContainsFunc(found, func(f Finding) bool { return f.ID == "api.primary" && f.Status == "ok" }) {
		t.Errorf("check %+v %v", found, err)
	}
	if err := c.Disconnect(ctx, all[0].ID); err != nil {
		t.Error(err)
	}
	if all, err = c.Connections(ctx); err != nil || len(all) != 1 {
		t.Errorf("after the removal %+v %v", all, err)
	}
	var e *Error
	if err := c.Connect(ctx, NewConnection{Kind: "pve", Address: other.URL}); !errors.As(err, &e) || !strings.Contains(e.Message, "name is required") {
		t.Errorf("a connection without a name gives %v", err)
	}
}

func TestWatch(t *testing.T) {
	c, _, id := signedIn(t)
	ctx := t.Context()
	if v, err := c.History(ctx); err != nil || len(v) == 0 || v[0].Cluster != id || v[0].Name != "web" || v[0].Who() != "root@pam" || v[0].Time.Unix() != 1766000000 {
		t.Errorf("history %+v %v", v, err)
	}
	if _, err := Send[any](ctx, c, http.MethodPost, "/api/v1/alerts", map[string]any{"severity": "warn", "message": "hot", "source": "lab"}); err != nil {
		t.Fatal(err)
	}
	v, err := c.Alerts(ctx, Active)
	if err != nil || len(v) != 1 || v[0].Message != "hot" || v[0].Times != 1 || v[0].Last.IsZero() {
		t.Fatalf("alerts %+v %v", v, err)
	}
	if err := c.MarkAlert(ctx, v[0].ID, Resolve); err != nil {
		t.Error(err)
	}
	if v, err := c.Alerts(ctx, Active); err != nil || len(v) != 0 {
		t.Errorf("open after it was resolved: %+v %v", v, err)
	}
	if v, err := c.Alerts(ctx, ""); err != nil || len(v) != 1 || v[0].Status != Resolved {
		t.Errorf("all %+v %v", v, err)
	}
	all, total, err := c.Audit(ctx, "", 2, 1)
	if err != nil || len(all) != 2 || total < 4 {
		t.Errorf("audit log %+v %d %v", all, total, err)
	}
	if v, n, err := c.Audit(ctx, "login", 10, 0); err != nil || len(v) != 1 || n != 1 || v[0].Email != "ada@example.test" {
		t.Errorf("sign-ins %+v %d %v", v, n, err)
	}
}

func TestAccounts(t *testing.T) {
	c, _, cluster := signedIn(t)
	ctx := t.Context()
	if err := c.AddAccount(ctx, "Bob", "bob@example.test", "another-horse-7"); err != nil {
		t.Fatal(err)
	}
	bob := func() Account {
		t.Helper()
		all, err := c.Accounts(ctx)
		for _, v := range all {
			if v.Email == "bob@example.test" {
				return v
			}
		}
		t.Fatalf("no Bob in %+v %v", all, err)
		return Account{}
	}
	if v := bob(); !v.Enabled || v.Super || v.Factor || v.Last != nil || v.Provider != "credentials" {
		t.Errorf("a new user %+v", v)
	}
	roles, err := c.Roles(ctx)
	if err != nil || len(roles) < 5 {
		t.Fatalf("roles %+v %v", roles, err)
	}
	id := bob().ID
	if err := c.GiveRole(ctx, id, "role_viewer", OneCluster, cluster); err != nil {
		t.Fatal(err)
	}
	got, err := c.Assignments(ctx, id)
	if err != nil || len(got) != 1 || got[0].Role.ID != "role_viewer" || got[0].Scope != OneCluster || got[0].Target != cluster {
		t.Fatalf("assignments %+v %v", got, err)
	}
	if err := c.TakeRole(ctx, got[0].ID); err != nil {
		t.Error(err)
	}
	if got, err := c.Assignments(ctx, id); err != nil || len(got) != 0 {
		t.Errorf("left %+v %v", got, err)
	}
	for _, err := range []error{c.SetPassword(ctx, id, "a-third-horse-5"), c.EndSessions(ctx, id), c.EnableAccount(ctx, id, false)} {
		if err != nil {
			t.Error(err)
		}
	}
	if bob().Enabled {
		t.Error("Bob is still enabled")
	}
	if err := c.DeleteAccount(ctx, id); err != nil {
		t.Error(err)
	}
	if all, err := c.Accounts(ctx); err != nil || len(all) != 1 {
		t.Errorf("after the deletion %+v %v", all, err)
	}
}

func TestShell(t *testing.T) {
	c, pve, id := signedIn(t)
	pve.Play = func(ctx context.Context, conn *websocket.Conn) {
		if _, login, err := conn.Read(ctx); err != nil || !strings.HasPrefix(string(login), "root@pam!harness:PVEVNC:") {
			return
		}
		_ = conn.Write(ctx, websocket.MessageText, []byte("OK"))
		for range 2 {
			_, got, err := conn.Read(ctx)
			if err != nil {
				return
			}
			_ = conn.Write(ctx, websocket.MessageBinary, fmt.Appendf(nil, "[%s]", got))
		}
		_ = conn.Close(websocket.StatusNormalClosure, "")
	}
	s, err := c.OpenShell(t.Context(), id, "pve1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Resize(80, 24); err != nil {
		t.Error(err)
	}
	if _, err := s.Write([]byte("é\r")); err != nil {
		t.Error(err)
	}
	said, err := io.ReadAll(s)
	if err != nil || string(said) != "[1:80:24:][0:3:é\r]" {
		t.Errorf("the shell said %q %v", said, err)
	}
	_ = s.Close()
}

func TestScreen(t *testing.T) {
	c, pve, id := signedIn(t)
	pve.Play = func(ctx context.Context, conn *websocket.Conn) {
		_ = conn.Write(ctx, websocket.MessageBinary, []byte("RFB 003.008\n"))
		_, _, _ = conn.Read(ctx)
	}
	s, err := c.OpenScreen(t.Context(), Ref{id, "qemu", "pve1", 100})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	hello := make([]byte, 12)
	if _, err := io.ReadFull(s, hello); err != nil || string(hello) != "RFB 003.008\n" || s.Password == "" {
		t.Errorf("%q %v", hello, err)
	}
}

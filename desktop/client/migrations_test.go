package client

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// withSSH signs in to a new server with a cluster whose nodes take SSH.
func withSSH(t *testing.T) (c *Client, db *pgxpool.Pool, pve *servertest.Cluster, shell *servertest.Shell, cluster string) {
	t.Helper()
	server, db := servertest.StartDB(t)
	c, ctx := trusted(t, server), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	pve = servertest.NewCluster(t)
	shell = pve.Shell(t)
	made, err := Send[data[struct{ ID string }]](ctx, c, http.MethodPost, "/api/v1/connections", pve.Connection())
	if err != nil {
		t.Fatal(err)
	}
	cluster = made.Data.ID
	// The first sign-in only shows the key of the host.
	tried, err := c.TrySSH(ctx, cluster, nil)
	if err != nil || len(tried) != 2 || tried[0].Status != "error" || tried[0].HostKey == nil {
		t.Fatalf("SSH before its key is confirmed: %+v %v", tried, err)
	}
	if err := c.ConfirmHostKey(ctx, tried[0].HostKey.Endpoint, tried[0].HostKey.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if tried, err = c.TrySSH(ctx, cluster, nil); err != nil || tried[0].Status != "ok" {
		t.Fatalf("SSH %+v %v", tried, err)
	}
	return c, db, pve, shell, cluster
}

func add(ctx context.Context, t *testing.T, c *Client, n NewSource) Connection {
	t.Helper()
	n.Password, n.Insecure = servertest.SourcePassword, true
	id, err := c.AddSource(ctx, n)
	if err != nil {
		t.Fatal(err)
	}
	return Connection{ID: id, Name: n.Name, Kind: n.Kind, Address: n.Address}
}

func TestSources(t *testing.T) {
	c, _, _, _, _ := withSSH(t)
	ctx := t.Context()
	vsphere, xen := servertest.NewVSphere(t), servertest.NewXen(t)
	all := map[string]Connection{
		"esxi":    add(ctx, t, c, NewSource{Name: "esx", Kind: VMware, Address: vsphere.ESXi, Way: "esxi", User: "root"}),
		"vcenter": add(ctx, t, c, NewSource{Name: "vc", Kind: VMware, Address: vsphere.VCenter, Way: "vcenter", User: "administrator@vsphere.local", Datacenter: "Vienna"}),
		"nutanix": add(ctx, t, c, NewSource{Name: "blocks", Kind: Nutanix, Address: servertest.NewPrism(t), User: "admin"}),
		"pool":    add(ctx, t, c, NewSource{Name: "pool", Kind: XCPng, Address: xen, Way: "xapi", User: "root"}),
		"xo":      add(ctx, t, c, NewSource{Name: "orchestra", Kind: XCPng, Address: xen, Way: "xo", User: "admin@admin.net"}),
		"hyperv":  add(ctx, t, c, NewSource{Name: "windows", Kind: HyperV, Address: servertest.NewHyperV(t), User: "Administrator", Share: "VMs"}),
	}
	for name, want := range map[string]struct {
		state   SourceState
		machine string
		first   Foreign
		disks   int
	}{
		"esxi":    {SourceState{Version: "VMware ESXi 8.0.3 build-1", Edition: "esx.enterprisePlus.cpuPackage"}, "vm-1", Foreign{Name: "web", Status: "running", CPUs: 4, Memory: 8192, EL10: true}, 2},
		"vcenter": {SourceState{Version: "VMware vCenter Server 8.0.3 build-2", Edition: "esx.enterprisePlus.cpuPackage", VCenter: true}, "vm-3", Foreign{Name: "win", Status: "stopped", CPUs: 2, Memory: 4096, Datacenter: "Vienna", Cluster: "Cluster A", Host: "esx1.lab"}, 1},
		"nutanix": {SourceState{Version: "6.8", Cluster: "blocks"}, "nx-1", Foreign{Name: "erp", Status: "stopped", CPUs: 4, Memory: 16384}, 1},
		"pool":    {SourceState{Version: "XCP-ng 8.3.0", Way: "xapi", Hosts: 1}, "u-1", Foreign{Name: "mail", Status: "running", CPUs: 2, Memory: 4096}, 1},
		"xo":      {SourceState{Version: "XO/XOA", Way: "xo", Hosts: 1}, "o-1", Foreign{Name: "mail", Status: "stopped", CPUs: 2, Memory: 4096}, 1},
		"hyperv":  {SourceState{Version: "Windows Server 2022", Name: "HV1"}, "11111111-2222-3333-4444-555555555555", Foreign{Name: "café", Status: "stopped", CPUs: 2, Memory: 4096}, 0},
	} {
		v := all[name]
		got, err := c.SourceState(ctx, v)
		if want := want.state; err != nil || got.Status != "online" || got.Version != want.Version || got.Edition != want.Edition || got.VCenter != want.VCenter || got.Cluster != want.Cluster || got.Way != want.Way || got.Hosts != want.Hosts || got.Name != want.Name {
			t.Errorf("%s says %+v %v", name, got, err)
		}
		list, err := c.Foreign(ctx, v)
		at := slices.IndexFunc(list, func(m Foreign) bool { return m.ID == want.machine })
		if err != nil || at < 0 {
			t.Errorf("machines of %s: %+v %v", name, list, err)
			continue
		}
		m := list[at]
		if f := want.first; m.Name != f.Name || m.Status != f.Status || m.CPUs != f.CPUs || m.Memory != f.Memory || m.EL10 != f.EL10 || m.Datacenter != f.Datacenter || m.Cluster != f.Cluster || m.Host != f.Host {
			t.Errorf("a machine of %s: %+v", name, m)
		}
		d, err := c.ForeignDetail(ctx, v, m.ID)
		if err != nil || d.Name != m.Name || d.CPUs != m.CPUs || d.Memory != m.Memory || len(d.Disks) != want.disks {
			t.Errorf("details of a machine of %s: %+v %v", name, d, err)
		}
	}
	d, err := c.ForeignDetail(ctx, all["esxi"], "vm-2")
	if err != nil || d.Snapshots != 1 || d.Disks[1].Mode != "independent_persistent" || d.Disks[0].Size != 20<<30 || d.Cards[0].Network != "VM Network" || d.Tools != "toolsNotInstalled" {
		t.Errorf("a machine with a snapshot: %+v %v", d, err)
	}
	if d, err = c.ForeignDetail(ctx, all["hyperv"], "11111111-2222-3333-4444-555555555555"); err != nil || !slices.Equal(d.Mounts, []string{"/mnt/hyperv/cafe/cafe.vhdx"}) {
		t.Errorf("files on Hyper-V: %+v %v", d, err)
	}
	networks, err := c.ForeignNetworks(ctx, all["esxi"].ID, []string{"vm-1", "vm-3"})
	if err != nil || !slices.Equal(networks, []ForeignNetwork{{"Storage & Backup", 1}, {"VM Network", 2}}) {
		t.Errorf("networks %+v %v", networks, err)
	}
	adapters, usual, err := c.CopyAdapters(ctx, all["esxi"].ID, "vm-1")
	if err != nil || len(adapters) != 2 || usual != "vmk0" || adapters[1].Address != "10.1.0.1" {
		t.Errorf("adapters %+v %q %v", adapters, usual, err)
	}

	// Changes.
	esx := all["esxi"]
	never := "nothing"
	if err := c.ChangeConnection(ctx, esx, Changed{Name: "esx one", User: "ada", Datacenter: &never, SSH: &SSH{On: true, User: "root", Port: 2222, Method: "password", Password: "ssh-secret"}, Limits: map[string]any{"migrationMaxPerSourceHost": 3, "migrationSyncIntervalSec": 600, "migrationCopyRateLimitPerHostMBps": nil}}); err != nil {
		t.Fatal(err)
	}
	s, err := c.Settings(ctx, esx.ID)
	if err != nil || s.Name != "esx one" || !s.SSH || s.SSHPort != 2222 || s.SSHMethod != "password" || !s.HasSecret || *s.AtOnceHost != 3 || *s.Interval != 600 || s.Rate != nil {
		t.Errorf("settings after a change %+v %v", s, err)
	}
	if got, err := c.SourceState(ctx, esx); err != nil || got.Status != "online" {
		t.Errorf("the password is gone after a change of the user: %+v %v", got, err)
	}
	refusedWith(t, c.ChangeConnection(ctx, esx, Changed{Address: "https://elsewhere.example"}), 400, "type the password again")
	if err := c.ChangeConnection(ctx, esx, Changed{Secret: "wrong"}); err != nil {
		t.Fatal(err)
	}
	if got, err := c.SourceState(ctx, esx); err != nil || got.Status != "auth_error" {
		t.Errorf("a wrong password: %+v %v", got, err)
	}
	if tried, err := c.TrySSH(ctx, esx.ID, &SSH{On: true, User: "root", Method: "password"}); err != nil || tried[0].Status != "error" {
		t.Errorf("SSH of a host that does not answer: %+v %v", tried, err)
	}
}

func TestMigrationChecks(t *testing.T) {
	c, _, _, shell, cluster := withSSH(t)
	ctx := t.Context()
	esx := add(ctx, t, c, NewSource{Name: "esx", Kind: VMware, Address: servertest.NewVSphere(t).ESXi, Way: "esxi", User: "root"})
	w := Way{esx.ID, "vm-1", cluster, "pve1"}

	tools, err := c.NodeTools(ctx, w, 1<<30, "")
	if err != nil || !tools.SSH || !tools.Converter || !tools.Drivers || !tools.Enough || len(tools.Problems) != 0 || tools.About.Version != "2.6.0" || tools.Places[0].Path != "/var/lib/vz" {
		t.Errorf("tools of a ready node %+v %v", tools, err)
	}
	if tools, err = c.NodeTools(ctx, w, 0, "cafe"); err != nil || !slices.Equal(tools.Files, []string{"/mnt/hyperv/cafe/cafe.vhdx"}) {
		t.Errorf("files on the share %+v %v", tools, err)
	}
	levels, err := c.CPULevels(ctx, w)
	if err != nil || len(levels) != 2 || *levels[0].Level != 3 || *levels[1].Level != 2 {
		t.Errorf("processors %+v %v", levels, err)
	}
	rooms, err := c.Rooms(ctx, w, map[string]float64{"local": 240 << 30, "fast": 240 << 30})
	if err != nil || len(rooms) != 2 || !rooms[0].Enough || rooms[1].Enough || rooms[1].Kind != "dir" {
		t.Errorf("room %+v %v", rooms, err)
	}
	if d, err := c.Download(ctx, w); err != nil || d.Status != "skipped" {
		t.Errorf("downloads of a single host %+v %v", d, err)
	}
	warm, err := c.WarmNode(ctx, w, "vmk1", "fast", 240<<30)
	if err != nil || !warm.OK || warm.Copy == nil || !warm.Copy.OK || warm.Copy.Address != "10.1.0.1" || !warm.Space.Enough || len(warm.Conversion.Windows) != 0 {
		t.Errorf("a ready node %+v %v", warm, err)
	}

	shell.Ready.Store(false)
	if warm, err = c.WarmNode(ctx, w, "", "", 0); err != nil || warm.OK || len(warm.Missing) == 0 || !warm.Installable || len(warm.Conversion.Linux) == 0 {
		t.Errorf("a node with nothing %+v %v", warm, err)
	}
	if tools, err = c.NodeTools(ctx, w, 0, ""); err != nil || tools.Converter || len(tools.Problems) == 0 {
		t.Errorf("tools of a node with nothing %+v %v", tools, err)
	}
	if err := c.Install(ctx, w, InstallTools); err != nil {
		t.Error(err)
	}
	if err := c.Install(ctx, w, InstallDrivers); err != nil {
		t.Error(err)
	}
	if p, err := c.DriverProgress(ctx, w); err != nil || p.Done || p.Percent < 50 {
		t.Errorf("a download on its way %+v %v", p, err)
	}
	shell.Percent.Store(100)
	if p, err := c.DriverProgress(ctx, w); err != nil || !p.Done || p.Error != "" {
		t.Errorf("a download that ended %+v %v", p, err)
	}
	shell.Ready.Store(false)
	if warm, err = c.PrepareWarm(ctx, w); err != nil || !warm.OK {
		t.Errorf("a node after its preparation %+v %v", warm, err)
	}

	b := NewBatch{MigrationPlan: MigrationPlan{Source: esx.ID, Target: cluster, Storage: "local", Way: Warm}, Machines: []BatchMachine{{Machine: "vm-1", Name: "web", Node: "pve1"}, {Machine: "vm-2", Name: "old-app", Node: "pve2"}}}
	hints, err := c.CheckBatch(ctx, b, VMware)
	if err != nil || len(hints) != 1 || !hints[0].Stops || !strings.Contains(hints[0].Text, "Not enough space on local (pve1)") {
		t.Errorf("checks of a batch %+v %v", hints, err)
	}
	b.Storage, b.Way = "fast", Offline
	if hints, err = c.CheckBatch(ctx, b, VMware); err != nil || len(hints) != 0 {
		t.Errorf("checks of a batch that fits %+v %v", hints, err)
	}
}

func TestMigrations(t *testing.T) {
	c, db, _, _, cluster := withSSH(t)
	ctx := t.Context()
	esx := add(ctx, t, c, NewSource{Name: "esx", Kind: VMware, Address: servertest.NewVSphere(t).ESXi, Way: "esxi", User: "root"})
	column := func(id, name string) (out string) {
		t.Helper()
		if err := db.QueryRow(ctx, `SELECT coalesce(`+name+`::text, '') FROM migration_jobs WHERE id = $1`, id).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	manual := `'{"migrationType": "warm", "cutoverMode": "manual", "convertGuest": true}'`
	servertest.Migration(t, db, "warm", esx.ID, cluster, map[string]string{"status": "'delta_sync'", "current_step": "'delta_sync'", "config": manual, "target_vmid": "120", "progress": "80", "bytes_transferred": "1000", "total_bytes": "5000", "hold_idle_at": "now() AT TIME ZONE 'UTC'",
		"logs": `'[{"level": "info", "msg": "one", "ts": "2026-12-24T10:00:00.000Z"}, {"level": "warn", "msg": "two", "ts": "2026-12-24T10:00:01.000Z"}]'`})
	m, err := c.Migration(ctx, "warm", 0)
	if err != nil || m.Name != "web" || !m.Ready() || m.Over() || m.VMID != 120 || m.Chosen.Way != Warm || len(m.Log) != 2 || m.Log[1].Level != "warn" || m.Idle == nil {
		t.Fatalf("a migration %+v %v", m, err)
	}
	if m, err = c.Migration(ctx, "warm", m.Lines); err != nil || len(m.Log) != 0 || m.Lines != 2 {
		t.Errorf("a log that is known already is sent again: %+v %v", m, err)
	}

	must(c.SetSyncInterval(ctx, "warm", 300))
	if i, err := c.SyncInterval(ctx, "warm"); err != nil || i.Seconds != 300 || !i.Own || !i.Editable {
		t.Errorf("interval %+v %v", i, err)
	}
	must(c.SetSyncInterval(ctx, "warm", 0))
	must(c.SetCopyRate(ctx, "warm", &CopyLimit{Rate: 50, Schedule: &Schedule{"08:00", "18:00", "Europe/Vienna", 200}}))
	if r, err := c.CopyRate(ctx, "warm"); err != nil || r.Limit == nil || r.Limit.Rate != 50 || r.Limit.Schedule.Rest != 200 || r.Scope != "job" || !r.Editable {
		t.Errorf("speed %+v %v", r, err)
	}
	must(c.SetCopyRate(ctx, "warm", nil))
	offer, err := c.TestOffer(ctx, "warm")
	if err != nil || len(offer.Storages) == 0 || !slices.Contains(offer.Bridges, "vmbr1") || offer.Usual != 14400 {
		t.Fatalf("what a test can use %+v %v", offer, err)
	}
	must(c.StartTest(ctx, "warm", offer.Storages[0].Name, "vmbr1", 20, 3600))
	if m, _ = c.Migration(ctx, "warm", 0); !m.Test.On() || m.Ready() {
		t.Errorf("a test that was asked for %+v", m)
	}
	must(c.EndTest(ctx, "warm"))
	if column("warm", "test_stop_requested_at") == "" {
		t.Error("the end of the test was not asked for")
	}
	refusedWith(t, c.CutOver(ctx, "warm"), 409, "Stop the running test")
	if _, err := db.Exec(ctx, `UPDATE migration_jobs SET test_state = NULL, test_request = NULL, test_stop_requested_at = NULL WHERE id = 'warm'`); err != nil {
		t.Fatal(err)
	}
	must(c.CutOver(ctx, "warm"))
	if column("warm", "cutover_requested_at") == "" {
		t.Error("the cutover was not asked for")
	}
	refusedWith(t, c.ForceOff(ctx, "warm"), 400, "not waiting for the source")
	must(c.CancelMigration(ctx, "warm", true))
	if column("warm", "cancel_removes_target") != "true" {
		t.Error("the new machine stays")
	}

	servertest.Migration(t, db, "off", esx.ID, cluster, map[string]string{"source_vm_id": "'vm-2'", "status": "'cutover'", "current_step": "'awaiting_power_off'", "config": manual})
	must(c.ForceOff(ctx, "off"))
	if column("off", "force_poweroff_requested_at") == "" {
		t.Error("nobody asked for the power off")
	}
	servertest.Migration(t, db, "root", esx.ID, cluster, map[string]string{"source_vm_id": "'vm-3'", "status": "'verify'", "current_step": "'awaiting_root_choice'", "config": `'{"migrationType": "warm", "v2vRootCandidates": [{"device": "/dev/sda1", "description": "AlmaLinux 9"}, {"device": "/dev/sdb1", "description": "old"}]}'`})
	if m, err = c.Migration(ctx, "root", 0); err != nil || !slices.Equal(m.Chosen.Roots, []Root{{"/dev/sda1", "AlmaLinux 9"}, {"/dev/sdb1", "old"}}) {
		t.Errorf("systems to choose from %+v %v", m.Chosen, err)
	}
	refusedWith(t, c.ChooseRoot(ctx, "root", "/dev/sdz"), 400, "one of the candidates")
	must(c.ChooseRoot(ctx, "root", "/dev/sda1"))
	if column("root", "root_choice") != "/dev/sda1" {
		t.Error("the choice is not stored")
	}

	// A host that refuses every change ends the migration, which can be tried
	// again.
	started, err := c.Migrate(ctx, Migrate{MigrationPlan: MigrationPlan{Source: esx.ID, Target: cluster, Storage: "fast", Way: Offline, Cards: []CardWish{{Index: 0, Bridge: "vmbr1", VLAN: 20, Address: "regenerate"}}, Size: &SizeWish{Cores: 2, Sockets: 1, MemoryMB: 4096}}, Machine: "vm-4", Name: "desk", Node: "pve1", VMID: 130, Disks: []DiskWish{{Index: 0, Storage: "local"}}})
	must(err)
	wait := func(id string) (m Migration) {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if m, err = c.Migration(ctx, id, 0); err != nil || m.Over() {
				break
			}
		}
		must(err)
		return m
	}
	if m = wait(started); m.Status != "failed" || m.Error == "" || len(m.Log) == 0 {
		t.Errorf("a migration that cannot work %+v", m)
	}
	again, err := c.TryAgain(ctx, started)
	if err != nil || again == started {
		t.Fatalf("again %q %v", again, err)
	}
	wait(again)
	all, err := c.Migrations(ctx, esx.ID, "vm-4")
	if err != nil || len(all) != 2 {
		t.Errorf("the migrations of a machine %+v %v", all, err)
	}
	bySource, byKind, err := c.MigrationTally(ctx)
	if err != nil || bySource[esx.ID].Failed != 2 || byKind[VMware].InProgress != 2 {
		t.Errorf("numbers %+v %+v %v", bySource, byKind, err)
	}
	_, err = c.Migrate(ctx, Migrate{MigrationPlan: MigrationPlan{Source: esx.ID, Target: cluster, Storage: "fast", Way: Offline}, Machine: "vm-3", Node: "pve1"})
	refusedWith(t, err, 409, "already in progress")

	maps := []NetworkMap{{"VM Network", "vmbr0", 0}, {"Storage & Backup", "vmbr1", 30}}
	must(c.SetNetworkMaps(ctx, esx.ID, cluster, maps))
	got, err := c.NetworkMaps(ctx, esx.ID, cluster)
	slices.SortFunc(got, func(a, b NetworkMap) int { return strings.Compare(b.Source, a.Source) })
	if err != nil || !slices.Equal(got, maps) {
		t.Errorf("networks %+v %v", got, err)
	}
	must(c.SetNetworkMaps(ctx, esx.ID, cluster, nil))
	if got, err = c.NetworkMaps(ctx, esx.ID, cluster); err != nil || len(got) != 0 {
		t.Errorf("networks after they were forgotten %+v %v", got, err)
	}
}

func TestBatches(t *testing.T) {
	c, db, _, _, cluster := withSSH(t)
	ctx := t.Context()
	esx := add(ctx, t, c, NewSource{Name: "esx", Kind: VMware, Address: servertest.NewVSphere(t).ESXi, Way: "esxi", User: "root"})
	plan := MigrationPlan{Source: esx.ID, Target: cluster, Storage: "fast", Way: Offline}

	_, err := c.MigrateBatch(ctx, NewBatch{MigrationPlan: plan, AtOnce: 1, Machines: []BatchMachine{{Machine: "vm-1", Name: "web", Node: "gone"}}})
	var no *Error
	if !errors.As(err, &no) || no.Message == "" {
		t.Errorf("a node that is not there: %v", err)
	}
	id, err := c.MigrateBatch(ctx, NewBatch{MigrationPlan: plan, AtOnce: 1, Machines: []BatchMachine{{Machine: "vm-3", Name: "win", Node: "pve1"}, {Machine: "vm-4", Name: "desk", Node: "pve2"}}})
	if err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if b, err := c.Batch(ctx, id, nil); err != nil || b.Counts.Failed == 2 {
			break
		}
	}
	b, err := c.Batch(ctx, id, nil)
	if err != nil || b.Total != 2 || b.Counts.Failed != 2 || b.Way != Offline || b.Jobs[1].Chosen.Way != Offline || b.Jobs[1].Node != "pve2" || b.Jobs[0].Lines == 0 {
		t.Errorf("a batch %+v %v", b, err)
	}

	if _, err := db.Exec(ctx, `INSERT INTO migration_batches (id, source_connection_id, target_connection_id, concurrency, status, updated_at) VALUES ('later', $1, $2, 2, 'paused', now())`, esx.ID, cluster); err != nil {
		t.Fatal(err)
	}
	manual := `'{"migrationType": "warm", "cutoverMode": "manual"}'`
	servertest.Migration(t, db, "ready", esx.ID, cluster, map[string]string{"batch_id": "'later'", "batch_order": "0", "status": "'delta_sync'", "config": manual})
	servertest.Migration(t, db, "waits", esx.ID, cluster, map[string]string{"batch_id": "'later'", "batch_order": "1", "source_vm_id": "'vm-2'", "status": "'queued'", "config": manual, "started_at": "NULL"})
	if b, err = c.Batch(ctx, "later", &MigrationBatch{Jobs: make([]Migration, 2)}); err != nil || b.Counts.Queued != 1 || b.Counts.Running != 1 || b.Jobs[0].Cutover != "manual" || b.Jobs[0].Interval == 0 || !b.Open() {
		t.Errorf("a batch that waits %+v %v", b, err)
	}
	if n, left, err := c.SetBatchInterval(ctx, "later", nil, 900); err != nil || n != 2 || len(left) != 0 {
		t.Errorf("interval of a batch %d %+v %v", n, left, err)
	}
	if err := c.SetBatchRate(ctx, "later", &CopyLimit{Rate: 80}); err != nil {
		t.Error(err)
	}
	if r, err := c.CopyRate(ctx, "ready"); err != nil || r.Scope != "batch" || r.Limit.Rate != 80 {
		t.Errorf("the speed of a batch %+v %v", r, err)
	}
	if n, left, err := c.CutBatchOver(ctx, "later", nil); err != nil || n != 1 || len(left) != 1 || left[0].Status != "queued" {
		t.Errorf("cutover of a batch %d %+v %v", n, left, err)
	}
	if n, err := c.CancelWaiting(ctx, "later"); err != nil || n != 1 {
		t.Errorf("cancelled %d %v", n, err)
	}
	if err := c.PauseBatch(ctx, id); err == nil {
		t.Error("a batch that is over can be paused")
	}
	all, err := c.Batches(ctx)
	if err != nil || len(all) != 2 || all[slices.IndexFunc(all, func(b MigrationBatch) bool { return b.ID == "later" })].Counts.Cancelled != 1 {
		t.Errorf("batches %+v %v", all, err)
	}
}

package app

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness"
)

// mover is a window of an administrator whose cluster lets the server in over
// SSH.
type mover struct {
	*window
	c       *client.Client
	db      *pgxpool.Pool
	pve     *servertest.Cluster
	shell   *servertest.Shell
	cluster string
}

func movers(t *testing.T) mover {
	t.Helper()
	server, db := servertest.StartDB(t)
	c, fingerprint := connected(t, server)
	ctx := t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	pve := servertest.NewCluster(t)
	shell := pve.Shell(t)
	made, err := client.Send[struct{ Data struct{ ID string } }](ctx, c, http.MethodPost, "/api/v1/connections", pve.Connection())
	if err != nil {
		t.Fatal(err)
	}
	tried, err := c.TrySSH(ctx, made.Data.ID, nil)
	if err != nil || tried[0].HostKey == nil {
		t.Fatalf("SSH %+v %v", tried, err)
	}
	if err := c.ConfirmHostKey(ctx, tried[0].HostKey.Endpoint, tried[0].HostKey.Fingerprint); err != nil {
		t.Fatal(err)
	}
	return mover{windowOf(t, c, fingerprint), c, db, pve, shell, made.Data.ID}
}

// source connects another platform.
func (m mover) source(n client.NewSource) client.Connection {
	m.t.Helper()
	n.Password, n.Insecure = servertest.SourcePassword, true
	id, err := m.c.AddSource(m.t.Context(), n)
	if err != nil {
		m.t.Fatal(err)
	}
	return client.Connection{ID: id, Name: n.Name, Kind: n.Kind, Way: n.Way}
}

func (m mover) esxi() client.Connection {
	m.t.Helper()
	return m.source(client.NewSource{Name: "esx", Kind: client.VMware, Way: "esxi", Address: servertest.NewVSphere(m.t).ESXi, User: "root"})
}

func TestSourcesOnConnections(t *testing.T) {
	w := movers(t)
	vsphere := servertest.NewVSphere(t)
	w.click("Connections")
	w.click("Add another platform")
	w.until("Fill in the name", true)
	w.fill("Name", "esx")
	w.fill("Address", vsphere.ESXi)
	w.fill("Password", "wrong")
	w.click("With a password")
	w.until("Fill in the password for SSH.", true)
	w.fill("Password for SSH", "ssh-secret")
	w.until("Fill in the password for SSH.", false)
	w.click("Check its certificate")
	w.until("could read the password", true)
	w.picture("source-add")
	w.click("Add")
	// It is tried at once, because the server takes any password at first.
	w.until("It refuses the user or the password.", true)
	w.until("127.0.0.1", true)
	w.picture("source-refused")
	w.click("Close")
	w.until("VMware ESXi", true)

	w.click("esx")
	w.click("Change")
	w.until("Save", true)
	w.refill("Address", "https://elsewhere.example")
	w.until("Type the password again", true)
	w.refill("Address", vsphere.ESXi)
	w.until("Type the password again", false)
	w.fill("Password", servertest.SourcePassword)
	w.click("Without")
	w.picture("source-change")
	w.click("Save")
	w.until("“esx” is changed", true)
	w.click("Check")
	w.until("It answers: VMware ESXi 8.0.3", true)
	w.picture("source-answers")
	w.click("Close")

	w.click("Add another platform")
	w.takes("Platform", "XCP-ng pool")
	w.until("Machines can come over while they run", true)
	w.takes("Platform", "Xen Orchestra")
	w.takes("Platform", "Hyper-V")
	w.until("Name of the share", true)
	w.takes("Platform", "Nutanix")
	w.fill("Name", "blocks")
	w.fill("Address", servertest.NewPrism(t))
	w.fill("Password", servertest.SourcePassword)
	w.click("Check its certificate")
	w.click("Add")
	w.until("It answers: 6.8, blocks", true)
	w.click("Close")
	w.tracked()

	// The cluster can be changed too, and its SSH is tried.
	w.click("lab")
	w.click("Change")
	w.until("API token", true)
	w.refill("Name", "lab one")
	w.click("Save")
	w.until("“lab one” is changed", true)
	all, err := w.c.Connections(t.Context())
	if err != nil || !slices.ContainsFunc(all, func(v client.Connection) bool { return v.Name == "lab one" && v.SSH }) || !slices.ContainsFunc(all, func(v client.Connection) bool { return v.Name == "esx" && v.Way == "esxi" && !v.SSH }) {
		t.Errorf("connections %+v %v", all, err)
	}
}

func TestForeignMachines(t *testing.T) {
	w := movers(t)
	w.click("Other machines")
	w.until("No other platform is connected.", true)
	esx := w.esxi()
	pool := w.source(client.NewSource{Name: "pool", Kind: client.XCPng, Way: "xapi", Address: servertest.NewXen(t), User: "root"})
	servertest.Migration(t, w.db, "running", esx.ID, w.cluster, map[string]string{"source_vm_id": "'vm-4'", "source_vm_name": "'desk'", "progress": "40", "current_step": "'streaming_disk_0'"})
	w.click("Open the connections")
	w.click("Other machines")
	w.until("It answers: VMware ESXi 8.0.3", true)
	w.until("Copies disk 1, 40 %", true)
	w.until("VMware Tools do not run in it", true)
	w.picture("foreign")

	w.click("desk") // it is on its way already
	w.click("Bring over")
	w.until("In the way", true)
	w.click("old-app")
	w.click("Details")
	w.until("is independent, so its changes cannot be followed.", true)
	w.until("It has 1 snapshot.", true)
	w.picture("foreign-details")
	w.click("Back")
	w.fill("Search these", "win")
	w.until("old-app", false)
	w.until("win", true)
	w.takes("From", pool.Name)
	w.until("mail", true)
	w.tracked()
}

func TestStanding(t *testing.T) {
	esxi, vcenter := client.Connection{Kind: client.VMware, Way: "esxi"}, client.Connection{Kind: client.VMware, Way: "vcenter"}
	withSSH := esxi
	withSSH.SSH = true
	pool, xo, hyperv := client.Connection{Kind: client.XCPng, Way: "xapi"}, client.Connection{Kind: client.XCPng, Way: "xo"}, client.Connection{Kind: client.HyperV}
	machine := func(status, system string) client.ForeignDetail {
		return client.ForeignDetail{Foreign: client.Foreign{Status: status, Tools: "toolsOk", ToolsRun: "guestToolsRunning"}, System: system}
	}
	runs, off, windows := machine("running", "Debian"), machine("stopped", "Debian"), machine("running", "Microsoft Windows Server 2022")
	bare := windows
	bare.ToolsRun = "guestToolsNotRunning"
	disk := runs
	disk.Disks = []client.ForeignDisk{{Label: "Hard disk 1", Mode: "independent_persistent"}}
	vsan := off
	vsan.Disks = []client.ForeignDisk{{Label: "Hard disk 1", File: "[vsanDatastore] x/x.vmdk"}}
	old := runs
	old.Hardware = "vmx-04"
	tpm := off
	tpm.TPM = true
	for _, v := range []struct {
		from  client.Connection
		m     client.ForeignDetail
		by    string
		level int
		says  string
	}{
		{esxi, off, client.Offline, fine, ""},
		{esxi, off, client.Warm, stop, "It is off"},
		{esxi, runs, client.Offline, look, "as if its power went"},
		{vcenter, runs, client.Offline, stop, "must be off"},
		{xo, runs, client.Offline, stop, "must be off"},
		{hyperv, runs, client.Offline, stop, "must be off"},
		{pool, runs, client.Warm, fine, ""},
		{esxi, runs, client.Live, stop, "needs SSH"},
		{withSSH, runs, client.Live, look, "is lost"},
		{esxi, runs, client.BootOver, stop, "needs SSH"},
		{vcenter, bare, client.Live, stop, "hold still"},
		{vcenter, bare, client.Warm, look, "cannot be asked to shut down"},
		{esxi, machine("suspended", ""), "", stop, "suspended"},
		{esxi, disk, client.Warm, look, "is independent"},
		{esxi, disk, client.Offline, look, "It runs"},
		{esxi, vsan, client.Offline, stop, "vSAN"},
		{vcenter, vsan, client.Offline, fine, ""},
		{esxi, old, client.Warm, look, "very old"},
		{esxi, tpm, client.Offline, look, "TPM"},
	} {
		all := standing(v.from, v.m, v.by, true)
		if worst(all) != v.level || v.says != "" && !slices.ContainsFunc(all, func(h hint) bool { return strings.Contains(h.text, v.says) && h.level == v.level }) {
			t.Errorf("%s %s, %s: %+v", v.from.Way, v.by, v.m.Status, all)
		}
	}
	for _, v := range []struct {
		from     client.Connection
		by       string
		converts bool
		bare     bool // it gets no drivers
	}{
		{vcenter, client.Warm, false, true}, {vcenter, client.Warm, true, false}, {vcenter, client.Live, true, false}, {esxi, client.Warm, true, false},
		{esxi, client.Offline, true, true}, {withSSH, client.Offline, true, false}, {withSSH, client.Offline, false, true}, {withSSH, client.Live, true, true}, {withSSH, client.BootOver, true, true},
	} {
		all := standing(v.from, windows, v.by, v.converts)
		if slices.ContainsFunc(all, func(h hint) bool { return strings.Contains(h.text, "gets no drivers") }) != v.bare {
			t.Errorf("a Windows from %s, %s: %+v", v.from.Way, v.by, all)
		}
	}
	for from, want := range map[client.Connection]int{esxi: 4, vcenter: 3, pool: 2, xo: 1, hyperv: 1} {
		if got := waysFrom(from); len(got) != want {
			t.Errorf("ways from %+v: %+v", from, got)
		}
	}
}

func (m mover) column(id, name string) (out string) {
	m.t.Helper()
	if err := m.db.QueryRow(m.t.Context(), `SELECT coalesce(`+name+`::text, '') FROM migration_jobs WHERE id = $1`, id).Scan(&out); err != nil {
		m.t.Fatal(err)
	}
	return out
}

// becomes waits until a column holds a text.
func (m mover) becomes(id, name, text string) {
	m.t.Helper()
	for end := time.Now().Add(20 * time.Second); !strings.Contains(m.column(id, name), text) || m.column(id, name) == ""; m.Frame() {
		if time.Now().After(end) {
			m.t.Fatalf("%s of %s is %q and not %q, it shows %q", name, id, m.column(id, name), text, m.Texts())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Keys of hosts and certificates of clusters are trusted only after a look.
func TestTrustOnConnections(t *testing.T) {
	w := movers(t)
	host := harness.NewSSH(t)
	w.click("Connections")
	w.click("Add another platform")
	w.fill("Name", "esx")
	w.fill("Address", servertest.NewVSphere(t).ESXi)
	w.fill("Password", servertest.SourcePassword)
	w.click("Check its certificate")
	w.click("With a password")
	w.fill("Port for SSH", strconv.Itoa(host.Port))
	w.fill("Password for SSH", harness.SSHPassword)
	w.click("Add")
	w.until("It answers: VMware ESXi", true)
	w.until("esx shows a key that nobody has trusted yet.", true)
	w.until("SHA256:", true)
	w.picture("source-host-key")
	w.click("Trust this key")
	w.until("lets ProxCenter in.", true)
	w.click("Close")

	// A key that changed is not trusted from here.
	if _, err := w.db.Exec(t.Context(), `UPDATE ssh_host_keys SET key_data = key_data || '\x00'::bytea`); err != nil {
		t.Fatal(err)
	}
	w.click("esx")
	w.click("Check")
	w.until("esx shows another key than the one that is trusted.", true)
	if w.HasText("Trust this key") {
		t.Error("a key that changed can be trusted with one click")
	}
	w.click("Close")
	w.click("lab")
	w.click("Check")
	w.until("shows another key than the one that is trusted.", true)
	w.picture("cluster-check")
	w.click("Close")

	w.click("lab")
	w.click("Change")
	w.until("API token", true)
	w.click("Check its certificate")
	w.click("Save")
	w.until("Trust it and save", true)
	w.picture("change-certificate")
	if v, err := w.c.Settings(t.Context(), w.cluster); err != nil || !v.Insecure {
		t.Errorf("it is changed before the certificate is trusted: %+v %v", v, err)
	}
	w.click("Trust it and save")
	w.until("“lab” is changed", true)
	if v, err := w.c.Settings(t.Context(), w.cluster); err != nil || v.Insecure || !v.SSH {
		t.Errorf("after the change: %+v %v", v, err)
	}
	w.tracked()
}

// Nobody sees these pages without the right to migrate.
func TestMigrationsNeedARight(t *testing.T) {
	w := movers(t)
	w.esxi()
	if err := w.c.SaveTenant(t.Context(), client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	guest := customer(t, w.c, tenantCalled(t, w.c, "Acme"), "eve@example.test", "role_tenant_viewer")
	for _, page := range []string{"Other machines", "Migrations", "Batches", "Preparation"} {
		guest.click(page)
		guest.until("You do not have the right to see this page. Ask an administrator for “vm.migrate”.", true)
		guest.click("Guests")
		guest.until("You do not have the right", false)
	}
}

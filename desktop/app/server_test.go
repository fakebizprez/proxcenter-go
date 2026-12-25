package app

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// inside opens the app on a new server and signs in for the first time.
func inside(t *testing.T) *window {
	t.Helper()
	w, _ := insideDB(t)
	return w
}

func insideDB(t *testing.T) (*window, *pgxpool.Pool) {
	t.Helper()
	server, db := servertest.StartDB(t)
	w := open(t, &keeper{})
	w.until("Connect to ProxCenter", true)
	w.fill("Server", server.URL)
	w.click("Connect")
	w.until("Trust this certificate?", true)
	w.click("Trust it")
	w.until("Set up ProxCenter", true)
	w.fill("Setup token", servertest.SetupToken)
	w.fill("Name", "Ada")
	w.fill("Email", "ada@example.test")
	w.fill("Password", password)
	w.click("Create administrator")
	w.until("0 of 0", true)
	return w, db
}

func TestLoadPages(t *testing.T) {
	w, db := insideDB(t)
	pve := servertest.NewCluster(t)
	if _, err := client.Send[any](t.Context(), w.app.client, http.MethodPost, "/api/v1/connections", pve.Connection()); err != nil {
		t.Fatal(err)
	}
	var points []any
	for i := range 48 {
		at := time.Now().Add(-24*time.Hour + time.Duration(i)*30*time.Minute).Unix()
		point := map[string]any{"time": at}
		if i < 20 || i > 26 { // it was off meanwhile
			point["cpu"], point["mem"], point["maxmem"], point["netin"], point["netout"] = 0.2+float64(i%7)/10, 2<<30, 4<<30, 40000*float64(i%5), 9000
		}
		points = append(points, point)
	}
	pve.Answer("GET /nodes/pve1/qemu/100/rrddata", points)
	pve.Answer("GET /nodes/pve1/rrddata", []any{map[string]any{"time": time.Now().Unix() - 60, "cpu": 0.5, "memused": 1, "memtotal": 2}})
	w.click("Refresh")
	w.until("1 of 2", true)
	w.click("Guests")
	w.until("dns", true)
	w.click("web")
	w.click("Details")
	w.click("Load")
	w.until("Processor. Highest: 80 %", true)
	w.until("Network in, and out in grey", true)
	w.picture("curves")
	w.click("Last month")
	w.until("Nothing is recorded for this time", true)

	w.click("Busiest guests")
	w.until("Nothing is recorded yet", true)
	w.click("Network traffic")
	w.until("Nothing is recorded yet", true)

	// Two hours later.
	if _, err := db.Exec(t.Context(), `INSERT INTO load_hours (connection_id, kind, object, at, readings, cores, cpu_sum, cpu_peak, memory_sum, memory_size, net_in)
		SELECT c.id, v.kind, v.object, date_trunc('hour', now() AT TIME ZONE 'UTC'), 4, 4, 0.4, 0.75, 4 * v.memory, 10, 5000000 FROM "Connection" c, (VALUES ('node', 'pve1', 7.0), ('node', 'pve2', 1.0), ('guest', '100', 2.0)) v(kind, object, memory)`); err != nil {
		t.Fatal(err)
	}
	w.click("Memory")
	w.until("0.4 of 4", true)
	w.picture("busiest")

	pve.Answer("GET /nodes/pve1/qemu/100/migrate", map[string]any{"running": 1, "allowed_nodes": []any{"pve2"}, "local_disks": []any{}, "local_resources": []any{}})
	pve.Answer("GET /cluster/resources", []any{
		map[string]any{"type": "node", "node": "pve1", "status": "online", "maxcpu": 4, "maxmem": 10}, map[string]any{"type": "node", "node": "pve2", "status": "online", "maxcpu": 4, "maxmem": 10},
		map[string]any{"type": "qemu", "vmid": 100, "name": "web", "node": "pve1", "status": "running", "maxcpu": 1},
	})
	w.click("Balance")
	w.until("The memory of pve1 goes from 70 to 50 %", true)
	w.until("Takes guests", true)
	w.until("Reading…", false)
	w.picture("balance")
	w.click("Nodes")
	w.click("pve1")
	w.click("Details")
	w.click("Empty it")
	w.until("web (100) goes to pve2", true)
	w.picture("emptying")
	pve.Calls()
	w.click("Move them")
	w.until("start to move", true)
	w.until("“pve1” is empty", true)
	if sent := pve.Calls(); !slices.ContainsFunc(sent, func(c string) bool {
		return strings.Contains(c, "/qemu/100/migrate") && strings.Contains(c, "POST") && strings.Contains(c, `"target":["pve2"]`)
	}) {
		t.Errorf("sent %q", sent)
	}
}

func TestServersPage(t *testing.T) {
	w, _, _, _ := ada(t, `INSERT INTO servers (name, holder, address, version, started, beat) VALUES
		('px1', 'one', 'https://px1.example.test', '1.6.0', now(), now() + interval '1 hour'), ('px2', 'two', 'https://px2.example.test', '1.6.0', now(), now() + interval '1 hour'), ('px3', 'three', '', '1.5.0', now(), now() - interval '1 hour')`,
		`INSERT INTO scheduler_leases (name, holder, expires_at) VALUES ('server', 'one', '2100-01-01')`)
	w.click("Server")
	w.click("Servers")
	w.until("stands by", true)
	w.until("does not answer", true)
	w.picture("servers")
	w.click("px3")
	w.click("Forget it")
	w.until("Forget px3?", true)
	w.click("Go on")
	w.until("px3 is forgotten", true)
	w.click("px2")
	w.click("Hand over to it")
	w.until("Running migrations and other work in progress are interrupted", true)
	w.click("Go on")
	w.until("px2 takes over in a few seconds", true)
}

func TestServerPage(t *testing.T) {
	w := inside(t)
	w.click("Server")
	w.until("Size of the database", true)
	w.picture("health")
	w.click("SSH keys")
	w.until("has not connected to a node over SSH yet", true)

	w.click("Certificate")
	w.until("HTTPS is off", true)
	w.until("made by the server", true)
	w.click("Set up")
	w.until("Oldest version allowed", true)
	w.fill("Domains, with commas between them", "pc.example.test, *.pc.example.test")
	w.click("Through its name server")
	w.until("API key", true)
	w.fill("Address of its API", "https://dns.example.test")
	w.fill("API key", "dns-secret")
	w.picture("https")
	w.click("Save")
	w.until("HTTPS is set up", true)
	w.until("Domains for an ordered certificate: pc.example.test, *.pc.example.test", true)
	w.click("Set up")
	w.until("API key", true)
	if w.HasText("dns-secret") {
		t.Error("the secret of a name server is shown again")
	}
	w.click("Cancel")
	w.until("Oldest version allowed", false)
	w.click("Bring your own")
	w.until("Paste both as PEM text", true)
	w.click("Cancel")
	w.until("Paste both as PEM text", false)
	w.picture("certificates")

	w.click("Encryption")
	w.until("There is no recovery key", true)
	w.click("Make a recovery key")
	w.until("It is shown only now", true)
	w.picture("recovery")
	w.click("I have kept it")
	w.until("It is shown only now", false)
	w.until("There is a recovery key", true)
	w.picture("encryption")

	w.click("Log forwarding")
	w.until("not sent anywhere", true)
	w.click("Add a syslog server")
	w.until("Send a test line", true)
	w.fill("Name", "Archive")
	w.fill("Server", "192.0.2.1")
	w.click("Save")
	w.until("192.0.2.1:514, udp", true)
	w.picture("syslog")
	w.click("Archive")
	w.click("Delete")
	w.until("Stop sending to", true)
	w.click("Go on")
	w.until("not sent anywhere", true)

	w.click("Configuration")
	w.click("Save to a file")
	w.until("Choose a passphrase", true)
	w.fill("Passphrase", "short")
	w.until("Use at least 12 characters", true)
	w.fill("Passphrase", "-but-long-enough")
	w.until("The two are not the same", true)
	w.fill("The same again", "short-but-long-enough")
	w.until("The two are not the same", false)
	w.click("Save")
	w.until("The configuration is saved", true)
	if len(w.file) == 0 || strings.Contains(string(w.file), "ada@example.test") {
		t.Errorf("saved %d bytes that anyone can read", len(w.file))
	}
	w.click("Choose a file")
	w.until("Its passphrase", true)
	w.fill("Its passphrase", "wrong")
	w.click("Look into it")
	w.until("The passphrase is wrong", true)
	w.click("Cancel")
	w.until("Its passphrase", false)
	w.click("Choose a file")
	w.until("Its passphrase", true)
	w.fill("Its passphrase", "short-but-long-enough")
	w.click("Look into it")
	w.until("Type replace to go on", true)
	w.picture("restore")
	w.fill("Type replace to go on", "replace")
	w.click("Replace everything")
	w.until("The configuration is restored", true)
}

func TestPrograms(t *testing.T) {
	w := inside(t)
	w.click("Programs")
	w.until("No program has an account", true)
	w.click("Add a program")
	w.until("What is it for?", true)
	w.fill("Name", "Backup script")
	w.fill("What is it for?", "Copies files at night")
	w.click("Add")
	w.until("Copies files at night", true)
	w.click("Backup script")
	w.picture("programs")

	w.click("Tokens")
	w.until("No tokens", true)
	w.click("Make a token")
	w.until("This program has no rights yet", true)
	w.click("Cancel")
	w.until("This program has no rights yet", false)
	w.click("Back")
	w.until("Copies files at night", true)
	w.click("Backup script")
	w.click("Roles")
	w.until("No roles, so no rights", true)
	w.click("Give a role")
	w.until("Kubernetes Viewer", true)
	w.click("Operator")
	w.choose("It holds", "Everywhere")
	w.click("Give it")
	w.until("has the role", true)
	w.click("Back")

	w.until("Copies files at night", true)
	w.click("Backup script")
	w.click("Tokens")
	w.click("Make a token")
	w.until("vms: read", true)
	w.fill("Name of the token", "night")
	w.click("vms: read")
	w.picture("token")
	w.click("Make it")
	w.until("It is shown only now", true)
	w.picture("token made")
	w.click("I have kept it")
	w.until("night", true)
	w.click("night")
	w.click("Replace")
	w.until("stops working at once", true)
	w.click("Go on")
	w.until("It is shown only now", true)
	w.click("I have kept it")
	w.click("night")
	w.click("Delete")
	w.until("Programs that use it", true)
	w.click("Go on")
	w.until("No tokens", true)
	w.click("Back")
	w.until("Copies files at night", true)
	w.click("Backup script")
	w.click("Disable")
	w.until("None of its tokens work", true)
	w.click("Go on")
	w.until("is disabled", true)
	w.click("Delete")
	w.until("gone for good", true)
	w.click("Go on")
	w.until("No program has an account", true)
}

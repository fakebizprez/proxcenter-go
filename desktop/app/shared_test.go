package app

import (
	"net/http"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness"
)

func TestSharedNetworksPage(t *testing.T) {
	w, c, pve, cluster := ada(t)
	ctx := t.Context()
	pve.Room()
	pve.Answer("GET /cluster/sdn/controllers", []any{map[string]any{"controller": "ec1", "type": "evpn", "asn": 65000, "peers": "10.0.0.1"}})
	east := servertest.NewCluster(t)
	east.Room()
	east.Answer("GET /cluster/sdn/controllers", []any{})
	east.Answer("POST /cluster/sdn/controllers", nil)
	body := east.Connection()
	body["name"] = "east"
	if _, err := client.Send[any](ctx, c, http.MethodPost, "/api/v1/connections", body); err != nil {
		t.Fatal(err)
	}
	if err := c.SaveTenant(ctx, client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	if err := c.SaveVDC(ctx, client.VDC{Tenant: tenantCalled(t, c, "Acme").ID, Cluster: cluster, Name: "Lab", Slug: "lab", Nodes: []string{"pve1"}, Storage: "ceph", Edge: "tenant", Processors: client.Processors{Mode: "unrestricted"}}); err != nil {
		t.Fatal(err)
	}
	w.click("Guests")
	w.click("Refresh") // the clusters to choose from
	w.until("east", true)
	w.click("Shared networks")
	w.until("No zones.", true)
	w.click("New zone")
	w.fill("Name", "Everywhere")
	w.fill("Name in Proxmox", "evz")
	w.fill("Zone number", "7000")
	w.fill("Networks from", "7001")
	w.fill("to", "7999")
	w.choose("First cluster", "lab")
	w.until("ec1", true)
	w.picture("zone-new")
	w.click("Save")
	w.until("The zone “Everywhere” is made", true)
	w.until("7001 to 7999", true)
	w.picture("zones")
	w.click("Everywhere")
	w.click("Its clusters")
	w.until("is gone there", true)
	w.click("Add a cluster")
	w.choose("Cluster", "east")
	w.until("AS number", true)
	w.picture("zone-join")
	w.click("Add")
	w.until("The cluster runs the zone now", true)
	w.picture("zone-clusters")
	w.click("Back")

	w.until("lab, east", true)
	east.Answer("DELETE /cluster/sdn/zones/evz", nil)
	pve.Answer("DELETE /cluster/sdn/zones/evz", nil)
	east.Answer("DELETE /cluster/sdn/controllers/evpn1", nil)
	w.click("Everywhere")
	w.click("Delete")
	w.fill("Type its name to go on", "Everywhere")
	w.click("Delete it")
	w.until("The zone “Everywhere” is deleted", true)
	w.until("No zones.", true)

	w.click("Networks of tenants")
	w.until("No networks.", true)
	w.click("New network")
	w.choose("Tenant", "Acme")
	w.fill("Name", "wide")
	w.fill("Addresses", "10.9.0.0/24")
	w.fill("Gateway", "10.9.0.1")
	w.picture("stretch-new")
	w.click("Make it")
	w.until("nothing yet", true)
	w.click("wide")
	w.click("Where it reaches")
	w.until("Bring it here", true)
	w.picture("stretch-reach")
	w.click("Bring it here")
	w.until("reaches “Lab” now", true)
	w.until("nothing yet", false)
	w.picture("stretches")
	w.click("Delete")
	w.fill("Type its name to go on", "wide")
	w.click("Delete it")
	w.until("still carried by 1 vDC", true)

	w.click("Numbers used twice")
	w.until("No number is used twice.", true)
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}
}

func TestCollisions(t *testing.T) {
	w, c, pve, _ := ada(t)
	east := servertest.NewCluster(t)
	for name, on := range map[string]*servertest.Cluster{"front": pve, "back": east} {
		on.Room()
		on.Answer("GET /cluster/sdn/zones", []any{map[string]any{"zone": "zvx", "type": "vxlan"}})
		on.Answer("GET /cluster/sdn/vnets", []any{map[string]any{"vnet": "v" + name, "zone": "zvx", "tag": 10000, "alias": name}})
	}
	body := east.Connection()
	body["name"] = "east"
	if _, err := client.Send[any](t.Context(), c, http.MethodPost, "/api/v1/connections", body); err != nil {
		t.Fatal(err)
	}
	w.click("Shared networks")
	w.until("Numbers used twice", true)
	w.click("Numbers used twice")
	w.until("front", true)
	w.until("back", true)
	w.picture("collisions")
}

func TestPoliciesPage(t *testing.T) {
	w, _, pve, _ := ada(t)
	pve.Room()
	w.click("Guests")
	w.until("web", true) // the clusters to choose from
	w.click("Storage policies")
	w.until("No policies.", true)
	w.click("New policy")
	w.fill("Name", "Gold")
	w.choose("On the storage", "ceph")
	w.fill("Most reads a second", "many")
	w.click("Save")
	w.until("Limits are whole numbers, or empty.", true)
	w.click("Most reads a second")
	for range "many" {
		w.Key(0, ui.KeyBackspace)
	}
	w.Type("1000")
	w.picture("policy-new")
	w.click("Save")
	w.until("The policy “Gold” is saved", true)
	w.until("1000 / s", true)
	w.picture("policies")
	w.click("Gold")
	w.click("Apply to disks")
	w.until("0 of the 0 disks it covers", true)
	w.picture("policy-apply")
	w.click("Cancel")
	w.click("Delete")
	w.click("Go on")
	w.until("The policy “Gold” is deleted", true)
	w.until("No policies.", true)
}

const usedCard = `INSERT INTO gpu_usage_hours (id, hour, connection_id, connection_name, node, vmid, vm_name, device_key, model_key, model_name, vdc_id, vdc_name, tenant_id, tenant_name, running_seconds, reserved_seconds) VALUES
	('h1', date_trunc('month', now() AT TIME ZONE 'UTC'), 'c', 'lab', 'pve1', 100, 'web', 'c:pve1:0000:01:00', '0x10de:0x2204', 'GeForce RTX 3090', 'v1', 'Lab', 'acme', 'Acme', 3600, 0),
	('h2', date_trunc('month', now() AT TIME ZONE 'UTC') + interval '1 hour', 'c', 'lab', 'pve1', 100, 'web', 'c:pve1:0000:01:00', '0x10de:0x2204', 'GeForce RTX 3090', 'v1', 'Lab', 'acme', 'Acme', 0, 3600)`

func TestGraphicsPage(t *testing.T) {
	w, c, pve, _ := ada(t, usedCard)
	pve.Graphics()
	w.click("Graphics cards")
	w.until("GeForce RTX 3090", true)
	w.click("GeForce RTX 3090")
	w.click("Give it to a guest")
	w.choose("Guest on “pve1”", "web (100), running")
	w.picture("card-give")
	w.click("Give it")
	w.until("The guest has the card", true)
	w.until("none", false)
	w.picture("cards")
	w.click("Take it from a guest")
	w.until("Programs in the guest that need the card stop working.", true)
	w.picture("card-take")
	pve.Answer("POST /nodes/pve1/qemu/100/config", harness.PVERefusal{Status: 500, Message: "only root can set it"})
	w.click("Take it")
	w.until("Proxmox refused the change.", true)

	w.click("What they cost")
	w.until("These cards have no price yet: GeForce RTX 3090.", true)
	w.click("Prices")
	w.until("An hour while its guest runs", true)
	w.fill("An hour while its guest runs", "1.5")
	w.fill("An hour while it is stopped", "0,5")
	w.picture("card-prices")
	w.click("Save")
	w.until("Together 2.00 EUR", true)
	w.picture("card-costs")
	files := w.saves()
	w.click("Save as a table")
	w.until("is saved", true)
	if v, _ := files.Load("graphics-cards-" + thisMonth() + ".csv"); v == nil || !strings.Contains(v.(string), "cost_EUR") {
		t.Errorf("the file holds %q", v)
	}
	w.click("Earlier")
	w.until("No guest had a graphics card in this month.", true)
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}

	if err := c.SaveTenant(t.Context(), client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	bob := customer(t, c, tenantCalled(t, c, "Acme"), "bob@example.test", "role_tenant_admin")
	bob.click("Tenants")
	bob.until("Only the provider of this server sees this page", true)
}

func TestCardLoad(t *testing.T) {
	w, _, pve, cluster, db := adaDB(t)
	pve.Graphics()
	if _, err := db.Exec(t.Context(), `INSERT INTO card_readings (connection_id, card, vmid, at, load, memory, memory_size, temperature, power, power_limit)
		SELECT $1, $1 || ':pve1:0000:01:00', 0, (now() AT TIME ZONE 'UTC') - n * interval '5 minutes', 0.5 + 0.4 * sin(n / 9.0), 1e10 + n * 1e7, 25769803776, 50 + n % 20, 210, 350 FROM generate_series(0, 280) n`, cluster); err != nil {
		t.Fatal(err)
	}
	w.click("Graphics cards")
	w.until("How busy", true)
	w.click("How busy")
	w.until("210 of 350 W", true)
	w.click("GeForce RTX 3090 as seen by its node")
	w.until("The highest temperature was 69 °C.", true)
	w.picture("card-load")
	w.click("What is read")
	w.until("Places with cards", true)
	w.until("Node pve1", true)
	w.click("pve1")
	w.click("Read its cards")
	w.until("The node cannot be asked", true)
	w.until("Stop reading", true)
	w.picture("card-places")
	w.click("Stop reading")
	w.until("Read its cards", true)
	w.click("Done")
	var left int
	if err := db.QueryRow(t.Context(), `SELECT count(*) FROM card_places`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d places are left, %v", left, err)
	}
}

package client

import (
	"net/http"
	"strings"
	"testing"
)

const usedCard = `INSERT INTO gpu_usage_hours (id, hour, connection_id, connection_name, node, vmid, vm_name, device_key, model_key, model_name, vdc_id, vdc_name, tenant_id, tenant_name, running_seconds, reserved_seconds) VALUES
	('h1', '2026-02-01', 'c', 'lab', 'pve1', 100, 'web', 'c:pve1:0000:01:00', '0x10de:0x2204', 'GeForce RTX 3090', 'v1', 'Lab', 'acme', 'Acme', 3600, 0),
	('h2', '2026-02-02', 'c', 'lab', 'pve1', 100, 'web', 'c:pve1:0000:01:00', '0x10de:0x2204', 'GeForce RTX 3090', 'v1', 'Lab', 'acme', 'Acme', 0, 3600)`

func TestGraphicsCards(t *testing.T) {
	c, pve, _ := billed(t, usedCard)
	pve.Graphics()
	ctx := t.Context()
	all, silent, err := c.GraphicsCards(ctx)
	if err != nil || len(silent) > 0 || len(all) != 1 || all[0].Name != "GeForce RTX 3090" || all[0].Node != "pve1" || len(all[0].Guests) != 0 {
		t.Fatalf("%+v %q %v", all, silent, err)
	}
	takers, err := c.CardTakers(ctx, all[0])
	if err != nil || len(takers) != 1 || takers[0].Name != "web" {
		t.Fatalf("%+v %v", takers, err)
	}
	_, err = c.GiveCard(ctx, all[0], "100", "nvidia-471")
	refusedWith(t, err, http.StatusConflict, "not handed out in parts")
	if waits, err := c.GiveCard(ctx, all[0], "100", ""); err != nil || !waits {
		t.Fatalf("%v %v", waits, err)
	}
	if all, _, err = c.GraphicsCards(ctx); err != nil || len(all[0].Guests) != 1 || all[0].Guests[0].Slot != "hostpci0" {
		t.Fatalf("%+v %v", all, err)
	}
	_, err = c.GiveCard(ctx, all[0], "100", "")
	refusedWith(t, err, http.StatusConflict, "has the card already")
	if _, err := c.TakeCard(ctx, all[0], all[0].Guests[0]); err != nil {
		t.Error(err)
	}
	if calls := strings.Join(pve.Calls(), "\n"); !strings.Contains(calls, `"delete":["hostpci0"]`) {
		t.Errorf("Proxmox got %s", calls)
	}

	p, err := c.CardPrices(ctx)
	if err != nil || len(p.Models) != 1 || !p.Counting {
		t.Fatalf("%+v %v", p, err)
	}
	b, err := c.CardBill(ctx, "2026-02")
	if err != nil || len(b.Unpriced) != 1 || len(b.Owners) != 1 || b.Owners[0].Guests[0].Cost != nil || b.Owners[0].Guests[0].Guest != "web" {
		t.Errorf("%+v %v", b, err)
	}
	p.Currency, p.Prices = "USD", []CardPrice{{Model: p.Models[0].ID, Name: p.Models[0].Name, Running: 1.5, Reserved: 0.5}}
	if err := c.SetCardPrices(ctx, p); err != nil {
		t.Fatal(err)
	}
	if b, err = c.CardBill(ctx, "2026-02"); err != nil || b.Total.Cost != 2 || b.Currency != "USD" || len(b.Unpriced) != 0 {
		t.Errorf("%+v %v", b, err)
	}
	p.Prices[0].Running = -1
	refusedWith(t, c.SetCardPrices(ctx, p), http.StatusBadRequest, "")
	if raw, err := c.CardBillFile(ctx, "2026-02"); err != nil || !strings.Contains(string(raw), "cost_USD") {
		t.Errorf("%q %v", raw, err)
	}

	if err := c.SaveTenant(ctx, Tenant{Name: "Acme", Slug: "acme", Kind: Datacenters}); err != nil {
		t.Fatal(err)
	}
	bob := memberOf(t, c, theTenant(ctx, t, c, "acme"), "bob@example.test", "role_tenant_admin")
	_, _, err = bob.GraphicsCards(ctx)
	refusedWith(t, err, http.StatusNotFound, "")
	_, err = bob.CardBill(ctx, "2026-02")
	refusedWith(t, err, http.StatusNotFound, "")
}

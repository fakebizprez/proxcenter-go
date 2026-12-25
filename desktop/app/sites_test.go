package app

import (
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

func TestSites(t *testing.T) {
	w, c, _, cluster := ada(t)
	ctx := t.Context()
	w.click("Sites")
	w.until("Default", true)
	w.until("all that has no other site", true)
	w.click("Add a site")
	w.fill("Name", "Oslo 1")
	w.fill("Place", "Oslo")
	w.fill("Country", "Norway")
	w.choose("Power from", "Norway")
	w.overwrite("PUE", "0.5")
	w.click("Save")
	w.until("The PUE must be a number from 1 up.", true)
	w.overwrite("PUE", "1.1")
	w.overwrite("Price of a kWh", "0.09")
	w.picture("site")
	w.click("Save")
	w.until("0.02 kg", true)

	// A node there, and then the whole cluster.
	w.click("Oslo 1")
	w.click("What stands there")
	w.until("A cluster stands there", true)
	w.click("pve2")
	w.picture("site-nodes")
	w.click("Save")
	w.until("1 node", true)
	site := func() client.Site {
		all, err := c.Sites(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return *pick(all, func(v client.Site) string { return v.Name }, "Oslo 1")
	}
	if v := site(); v.Grid != "norway" || v.CO2 != 0.02 || v.PUE != 1.1 || v.Price != 0.09 || v.Usual {
		t.Errorf("site %+v", v)
	}
	if v, err := c.StandsAt(ctx, site()); err != nil || len(v.Clusters) != 0 || len(v.Nodes) != 1 || v.Nodes[0] != (client.SiteNode{Cluster: cluster, Node: "pve2"}) {
		t.Errorf("standing %+v %v", v, err)
	}
	w.click("What stands there")
	w.until("A cluster stands there", true)
	w.click("lab")
	w.until("pve2", false)
	w.click("Save")
	w.until("1 cluster", true)
	if v, err := c.StandsAt(ctx, site()); err != nil || len(v.Clusters) != 1 || len(v.Nodes) != 0 {
		t.Errorf("standing %+v %v", v, err)
	}
	w.picture("sites")
	w.click("What stands there")
	w.until("A cluster stands there", true)
	w.click("lab")
	w.click("Save")
	w.until("1 cluster", false)
	w.click("Delete")
	w.click("Go on")
	w.until("Oslo 1", false)
	w.tracked()
}

func TestMeasuring(t *testing.T) {
	w, c, _, _ := ada(t)
	ctx := t.Context()
	if _, err := w.db.Exec(ctx, `INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_snapshots, used_backups)
		VALUES ('h1', 'gone-1', 'Old lab', 'gone', 'Globex', 'x', 'vdc-old', $1, 4, 8192, 102400, 2, 0, 0)`, time.Now().Add(-2*time.Hour).UTC()); err != nil {
		t.Fatal(err)
	}
	w.click("Virtual datacenters")
	w.until("No virtual datacenters.", true)
	w.click("Measuring")
	w.until("1 measurement, the last on", true)
	w.overwrite("Every so many minutes", "0")
	w.click("Save")
	w.until("Measure every 1 to 1440 minutes", true)
	w.overwrite("Every so many minutes", "30")
	w.picture("measuring")
	w.click("Save")
	w.until("Measuring the use", false)
	if m, d, err := c.Measuring(ctx); err != nil || m != (client.Measuring{On: true, Minutes: 30, Days: 400}) || d.Count != 1 {
		t.Errorf("%+v %+v %v", m, d, err)
	}
	w.click("Deleted ones")
	w.until("Globex", true)
	w.picture("past")
	w.click("Old lab")
	w.click("Show the use")
	w.until("was for Globex and is deleted", true)
	w.click("30 days")
	w.until("Reading…", false)
	w.until("Nothing was measured", false)
	w.picture("past-use")
	w.click("Back")
	w.click("Back")
	w.until("No virtual datacenters.", true)
	w.tracked()
}

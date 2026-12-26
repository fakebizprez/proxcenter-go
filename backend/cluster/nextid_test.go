package cluster

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// A guest whose image is still being fetched is not there yet, so Proxmox offers its
// number once more. Whoever took it would fail, or the other one.
func TestNextIDOfAPromisedNumber(t *testing.T) {
	k, pve := apitest.New(t), lab.New(t, "pve1", nil)
	apitest.Connect(t, k, "c", pve.URL, lab.Token)
	for _, vmid := range []int{100, 101, 103} {
		pve.Put(vmid, lab.Guest{Kind: "qemu", Config: map[string]any{}})
	}
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, vmid_range_start, vmid_range_end, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', 101, 110, now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v', 't', 'c', 'v', 'v', 'p', 'z')`)
	next := func(tenant, query string) (id any, available bool) {
		t.Helper()
		c := apitest.Call(t, k, "", "id", "c")
		c.Caller.Tenant = tenant
		c.R.URL.RawQuery = query
		if err := nextID(c); err != nil {
			t.Fatal(err)
		}
		var out vmid
		if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.ID, out.Available
	}
	if id, _ := next("default", ""); id != 102.0 {
		t.Errorf("the next number is %v", id)
	}
	apitest.Exec(t, k, `INSERT INTO deployments (id, connection_id, node, vmid, status, created_at, updated_at, completed_at) VALUES
		('now', 'c', 'pve1', 102, 'downloading', now() AT TIME ZONE 'UTC', now(), NULL),
		('ended', 'c', 'pve1', 104, 'failed', now() AT TIME ZONE 'UTC', now(), now() AT TIME ZONE 'UTC'),
		('elsewhere', 'other', 'pve1', 104, 'downloading', now() AT TIME ZONE 'UTC', now(), NULL),
		('broke off', 'c', 'pve1', 104, 'downloading', now() AT TIME ZONE 'UTC' - interval '61 minutes', now(), NULL)`)
	if id, _ := next("default", ""); id != 104.0 {
		t.Errorf("while 102 is being made, the next number is %v, want 104", id)
	}
	if _, free := next("default", "vmid=102"); free {
		t.Error("102 is free while it is being made")
	}
	if _, free := next("default", "vmid=104"); !free {
		t.Error("104 is not free")
	}
	// In a range a number has to be free on every cluster of the tenant.
	if id, _ := next("t", ""); id != 105.0 {
		t.Errorf("in a range, the next number is %v, want 105", id)
	}
	if _, free := next("t", "vmid=102"); free {
		t.Error("102 is free in a range while it is being made")
	}
}

// What comes after a promised number must be one that Proxmox takes, too.
func TestNextIDAsksProxmox(t *testing.T) {
	k, pve := apitest.New(t), lab.New(t, "pve1", nil)
	apitest.Connect(t, k, "c", pve.URL, lab.Token)
	promise := func(vmid int) {
		apitest.Exec(t, k, `DELETE FROM deployments`, fmt.Sprintf(`INSERT INTO deployments (id, connection_id, node, vmid, status, created_at, updated_at) VALUES ('now', 'c', 'pve1', %d, 'downloading', now() AT TIME ZONE 'UTC', now())`, vmid))
	}
	next := func() (string, error) {
		c := apitest.Call(t, k, "", "id", "c")
		err := nextID(c)
		return c.W.(*httptest.ResponseRecorder).Body.String(), err
	}
	pve.GivesNumbers(lab.NextID{Enforce: true, Unique: true, Lower: 100, Upper: 103})
	pve.Put(101, lab.Guest{Kind: "qemu", Config: map[string]any{}})
	pve.Drop(101) // so nobody gets the number again
	promise(100)
	if text, err := next(); err != nil || !strings.Contains(text, `"data":102,"available":true`) {
		t.Errorf("after a number that was used before: %s %v", text, err)
	}
	pve.GivesNumbers(lab.NextID{Enforce: true, Lower: 100, Upper: 101})
	var no *api.Refusal
	if text, err := next(); !errors.As(err, &no) || no.Status != http.StatusConflict {
		t.Errorf("at the end of the range: %s %v", text, err)
	}
}

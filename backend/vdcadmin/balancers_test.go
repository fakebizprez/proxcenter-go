package vdcadmin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// A virtual datacenter stays while a balancer is there, also one whose public address was
// taken away by an import. Nothing is sent to Proxmox.
func TestInUseByBalancer(t *testing.T) {
	k, s := stage(t)
	apitest.Exec(t, k, theVDC, `INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('n1', 'v1', 'net1', 'front', 1)`,
		`INSERT INTO balancers (id, vdc_id, network_id, public_ip_id, name, size, machines, listeners, state, created_at, updated_at) VALUES ('b', 'v1', 'n1', 'ip', 'shop', 'small', 1, '[]', 'serving', now(), now())`)
	try := func() error { return remove(apitest.Call(t, k, "", "id", "v1")) }
	var r *api.Refusal
	if err := try(); !errors.As(err, &r) || r.Status != http.StatusConflict {
		t.Fatalf("it was deleted: %v", err)
	}
	if raw, _ := json.Marshal(r.Body); !strings.Contains(string(raw), `"uses":{"balancers":["shop"]}`) || count(t, k, "vdcs") != 1 {
		t.Errorf("the refusal is %s", raw)
	}
	expect(t, "in use", s)
	apitest.Exec(t, k, `DELETE FROM balancers`)
	if err := try(); err != nil || count(t, k, "vdcs") != 0 {
		t.Errorf("without the balancer: %v", err)
	}
}

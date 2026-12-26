package vdcnet

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// A network stays while a balancer stands in it, also one whose making or deletion has
// stopped: its machines may still be there. Nothing is sent to Proxmox.
func TestInUseByBalancer(t *testing.T) {
	w, calls, _ := stage(t)
	at := place{vdc: "v1", tenant: "acme"}
	n, err := w.add(at, wishes{name: "web", kind: "vxlan", firewall: true, subnet: &subnetWish{cidr: "10.0.0.0/24", gateway: "10.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	w.exec(t, `INSERT INTO balancers (id, vdc_id, network_id, public_ip_id, name, size, machines, listeners, state, created_at, updated_at) VALUES ('b', 'v1', '`+n.ID+`', 'ip', 'shop', 'small', 1, '[]', 'building', now(), now())`)
	rows := w.rows(t)
	for _, change := range []string{`served_at = NULL`, `served_at = now(), state = 'serving'`, `deleting_at = now()`} {
		w.exec(t, `UPDATE balancers SET `+change)
		*calls = nil
		var r *api.Refusal
		if err := w.remove(at, "web"); !errors.As(mapped(err, changeStatus), &r) || r.Status != http.StatusConflict {
			t.Fatalf("%s: %v", change, err)
		}
		if body, _ := r.Body.(map[string]any); body["code"] != "IN_USE" || fmt.Sprint(body["uses"]) != "map[balancers:[shop]]" {
			t.Errorf("%s: %v", change, r.Body)
		}
		if len(*calls) != 0 || w.rows(t) != rows {
			t.Errorf("%s: sent %q", change, *calls)
		}
	}
	w.exec(t, `DELETE FROM balancers`)
	if err := w.remove(at, "web"); err != nil {
		t.Errorf("without the balancer: %v", err)
	}
}

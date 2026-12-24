package vdcnet

import (
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

func (w networks) call(t *testing.T, body string, id string) *api.Call {
	r := httptest.NewRequest("POST", "/", strings.NewReader(body)).WithContext(t.Context())
	r.SetPathValue("id", id)
	return &api.Call{Kit: w.Kit, W: httptest.NewRecorder(), R: r}
}

// A cluster that does not tell its VNIs may use the ones a zone wants. Node
// takes them for free, so the harness cannot check these answers.
func TestEVPNInDoubt(t *testing.T) {
	w, calls, fails := stage(t)
	w.exec(t, `UPDATE vdcs SET evpn_zone_id = NULL`)
	declare := `{"name":"New","zoneName":"evn","vrfVxlan":8000,"vniStart":8001,"vniEnd":8009,"members":[{"connectionId":"c1","controller":{"name":"ec1","mode":"create","asn":65000,"peers":"10.0.0.1"}}]}`
	for _, call := range []string{"GET /vnets", "GET /zones"} {
		fails[call] = true
		if err := createZone(w.call(t, declare, "")); !errors.Is(err, errVNIsUnknown) {
			t.Errorf("a zone is declared while %s fails: %v", call, err)
		}
		if err := changeZone(w.call(t, `{"vniEnd":7020}`, "ez")); !errors.Is(err, errVNIsUnknown) {
			t.Errorf("a range changes while %s fails: %v", call, err)
		}
		fails[call] = false
	}
	var zones, end int
	if err := w.DB.QueryRow(w.ctx, `SELECT count(*), max(vni_end) FROM sdn_evpn_zones`).Scan(&zones, &end); err != nil || zones != 1 || end != 7009 {
		t.Errorf("%d zones up to %d, %v", zones, end, err)
	}
	if len(*calls) != 0 {
		t.Errorf("changes: %q", *calls)
	}
}

// Node empties the clusters before the database refuses to delete the zone.
func TestDeleteEVPNZoneInUse(t *testing.T) {
	w, calls, _ := stage(t)
	at := place{vdc: "v1", tenant: "acme"}
	w.exec(t, `INSERT INTO sdn_evpn_zone_members (id, zone_id, connection_id, controller, controller_created, adopted, created_at) VALUES ('m1', 'ez', 'c1', 'ec1', true, false, now()), ('m2', 'ez', 'c2', 'ec1', true, false, now())`)
	if _, err := w.add(at, wishes{name: "wide", kind: "evpn", allVDCs: true}); err != nil {
		t.Fatal(err)
	}
	w.exec(t, `UPDATE vdcs SET evpn_zone_id = NULL`)
	*calls = nil
	err := deleteZone(w.call(t, "", "ez"))
	if text, _ := words(err); evpnStatus(text) != 409 {
		t.Errorf("a zone with a network is deleted: %v", err)
	}
	var members int
	if err := w.DB.QueryRow(w.ctx, `SELECT count(*) FROM sdn_evpn_zone_members`).Scan(&members); err != nil || members != 2 || len(*calls) != 0 {
		t.Errorf("%d members are left, %v, changes: %q", members, err, *calls)
	}
}

// A cluster that joins just before a zone is deleted must not keep it.
func TestDeleteEVPNZoneWaits(t *testing.T) {
	w, calls, _ := stage(t)
	w.exec(t, `UPDATE vdcs SET evpn_zone_id = NULL`)
	done := make(chan error, 1)
	if err := w.alone(func() error {
		go func() { done <- deleteZone(w.call(t, "", "ez")) }()
		select {
		case err := <-done:
			t.Error("the zone is deleted while it changes:", err)
			done <- err
		case <-time.After(300 * time.Millisecond):
		}
		w.exec(t, `INSERT INTO sdn_evpn_zone_members (id, zone_id, connection_id, controller, controller_created, adopted, created_at) VALUES ('m2', 'ez', 'c2', 'ec1', true, false, now())`)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(*calls, func(call string) bool { return strings.HasPrefix(call, "DELETE") }) {
		t.Errorf("the zone stays in the cluster: %q", *calls)
	}
}

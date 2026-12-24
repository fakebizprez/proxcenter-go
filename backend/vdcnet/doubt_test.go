package vdcnet

import (
	"errors"
	"fmt"
	"sync"
	"testing"
)

func (w networks) exec(t *testing.T, sql string) {
	t.Helper()
	if _, err := w.DB.Exec(w.ctx, sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// What one cluster does not tell is neither free nor unused.
func TestDoubt(t *testing.T) {
	w, calls, fails := stage(t)
	at := place{vdc: "v1", tenant: "acme"}
	w.exec(t, `INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end) VALUES ('p', 'v1', 'vmbr0', 100, 101)`)
	for _, call := range []string{"GET /vnets", "GET /zones"} {
		fails[call] = true
		for what, in := range map[string]wishes{
			"a VNI":        {name: "web", kind: "vxlan"},
			"a VLAN tag":   {name: "web", kind: "vlan", bridge: "vmbr0"},
			"a shared VNI": {name: "web", kind: "evpn", allVDCs: true},
		} {
			// Without a VLAN zone on the cluster no tag is in use there.
			if what == "a VLAN tag" && call == "GET /vnets" {
				continue
			}
			if _, err := w.add(at, in); !errors.Is(err, errNoNumber) {
				t.Errorf("%s while %s fails: %v", what, call, err)
			}
		}
		fails[call] = false
	}
	fails["GET /vnets"] = true
	if _, err := w.stretchedVNI(nil); !errors.Is(err, errNoNumber) {
		t.Errorf("a VNI for a stretched network: %v", err)
	}
	if n := w.rows(t); n != 0 || len(*calls) != 0 {
		t.Errorf("%d rows, and changes: %q", n, *calls)
	}
}

// Two requests at once do not both get the last place, nor the same number.
func TestAddAtOnce(t *testing.T) {
	w, _, _ := stage(t)
	const callers = 6
	rounds := 0
	race := func(kind string) (made int) {
		rounds++
		var work sync.WaitGroup
		errs := make([]error, callers)
		for i := range callers {
			work.Go(func() {
				vdc := []string{"v1", "v2"}[i%2]
				_, errs[i] = w.add(place{vdc: vdc, tenant: "acme"}, wishes{name: fmt.Sprintf("n%d-%d", rounds, i), kind: kind, vdcs: []string{vdc}})
			})
		}
		work.Wait()
		for _, err := range errs {
			if err == nil {
				made++
			} else if text, _ := words(err); !has(text, "uota exceeded") {
				t.Errorf("%s: %v", kind, err)
			}
		}
		return made
	}
	if made := race("vxlan"); made != callers {
		t.Errorf("%d networks of %d were made", made, callers)
	}
	var numbers int
	if err := w.DB.QueryRow(w.ctx, `SELECT count(DISTINCT vxlan_tag) FROM vdc_vnets`).Scan(&numbers); err != nil || numbers != callers {
		t.Errorf("%d numbers for %d networks, %v", numbers, callers, err)
	}

	w.exec(t, `INSERT INTO vdc_quotas (id, vdc_id, max_vnets) VALUES ('q1', 'v1', 2), ('q2', 'v2', 2)`)
	for _, kind := range []string{"vxlan", "evpn"} {
		w.exec(t, `DELETE FROM vdc_vnets WHERE id NOT IN (SELECT DISTINCT ON (vdc_id) id FROM vdc_vnets)`)
		w.exec(t, `DELETE FROM tenant_networks`)
		if made := race(kind); made != 2 { // each vDC has one already
			t.Errorf("%s: %d networks for 2 places", kind, made)
		}
	}
	if !making.TryLock() {
		t.Fatal("the lock is still held")
	}
	making.Unlock()
}

// An undo does not stop at a guest that cannot be read.
func TestUndoInDoubt(t *testing.T) {
	w, calls, fails := stage(t)
	at := place{vdc: "v1", tenant: "acme"}
	fails["guests"] = true
	w.exec(t, `ALTER TABLE vdc_vnets ADD CONSTRAINT none CHECK (vdc_id <> 'v2')`)
	if _, err := w.add(at, wishes{name: "wide", kind: "evpn", allVDCs: true}); err == nil {
		t.Fatal("half a network was made")
	}
	if n := w.rows(t); n != 0 {
		t.Errorf("%d rows are left", n)
	}
	if _, err := w.add(at, wishes{name: "own", kind: "vxlan"}); err != nil {
		t.Fatal(err)
	}
	*calls = nil
	if err := w.remove(at, "own"); !errors.Is(err, errMaybeInUse) {
		t.Errorf("a network that may be in use: %v", err)
	}
	if len(*calls) != 0 || w.rows(t) != 1 {
		t.Errorf("it was changed: %q", *calls)
	}
}

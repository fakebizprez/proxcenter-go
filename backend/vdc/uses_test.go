package vdc

import (
	"errors"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestUses(t *testing.T) {
	k := places(t)
	// Also runs the query of every feature once.
	for _, of := range []string{"vdc", "network", "address"} {
		if got, err := Uses(t.Context(), k.DB, of, "x"); err != nil || len(got) != 0 {
			t.Errorf("%s that nothing uses: %v, %v", of, got, err)
		}
		if err := Free(t.Context(), k.DB, of, "x"); err != nil {
			t.Errorf("%s that nothing uses: %v", of, err)
		}
	}

	before := slices.Clone(holders)
	t.Cleanup(func() { holders = before })
	apitest.Exec(t, k, `CREATE TABLE things (of text, id text, kind text, name text)`,
		`INSERT INTO things VALUES ('vdc', 'x', 'big', 'web'), ('vdc', 'x', 'big', 'app'), ('vdc', 'x', 'small', 'db'), ('vdc', 'y', 'big', 'other'), ('network', 'x', 'big', 'net'), ('address', 'x', 'small', 'ip')`)
	for of := range holdable {
		for _, kind := range []string{"big", "small"} {
			Holds(of, kind, `SELECT name FROM things WHERE of = '`+of+`' AND kind = '`+kind+`' AND id = $1 ORDER BY name`)
		}
	}
	for of, want := range map[string]map[string][]string{
		"vdc": {"big": {"app", "web"}, "small": {"db"}}, "network": {"big": {"net"}}, "address": {"small": {"ip"}},
	} {
		if got, err := Uses(t.Context(), k.DB, of, "x"); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, %v", of, got, err)
		}
	}
	var r *api.Refusal
	if err := Free(t.Context(), k.DB, "vdc", "x"); !errors.As(err, &r) || r.Status != http.StatusConflict {
		t.Fatalf("a vDC in use: %v", err)
	}
	if want := map[string]any{"error": "This virtual datacenter is still in use by app, web, db. Remove that first.", "code": "IN_USE", "uses": map[string][]string{"big": {"app", "web"}, "small": {"db"}}}; !reflect.DeepEqual(r.Body, any(want)) {
		t.Errorf("the refusal is %v", r.Body)
	}
	apitest.Exec(t, k, `INSERT INTO things SELECT 'network', 'x', 'big', 'n' || n FROM generate_series(1, 9) n`)
	if err := Free(t.Context(), k.DB, "network", "x"); !errors.As(err, &r) || r.Body.(map[string]any)["error"] != "This network is still in use by n1, n2, n3, n4, n5 and 5 more. Remove that first." {
		t.Errorf("a network with many uses: %v", err)
	}

	// Who needs a network of a vDC needs the vDC, and is named once.
	apitest.Exec(t, k, `INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('n1', 'v1', 'a', 'front', 1), ('n2', 'v1', 'b', 'back', 2), ('n3', 'v2', 'c', 'other', 3)`,
		`INSERT INTO things VALUES ('vdc', 'v1', 'big', 'web'), ('network', 'n1', 'big', 'web'), ('network', 'n1', 'small', 'db'), ('network', 'n2', 'big', 'app'), ('network', 'n3', 'big', 'of beta'), ('network', 'v1', 'big', 'no')`)
	if got, err := Uses(t.Context(), k.DB, "vdc", "v1"); err != nil || !reflect.DeepEqual(got, map[string][]string{"big": {"web", "app"}, "small": {"db"}}) {
		t.Errorf("a vDC with networks: %v, %v", got, err)
	}
	if got, err := Uses(t.Context(), k.DB, "network", "n1"); err != nil || !reflect.DeepEqual(got, map[string][]string{"big": {"web"}, "small": {"db"}}) {
		t.Errorf("one of its networks: %v, %v", got, err)
	}

	// Nobody takes silence for a no.
	for _, of := range []string{"", "vnet"} {
		if _, err := Uses(t.Context(), k.DB, of, "x"); err == nil {
			t.Errorf("nothing uses a %q", of)
		}
	}
	Holds("vdc", "gone", `SELECT name FROM a_table_that_is_missing WHERE id = $1`)
	if got, err := Uses(t.Context(), k.DB, "vdc", "y"); err == nil {
		t.Errorf("a lookup that fails: %v", got)
	}
	if err := Free(t.Context(), k.DB, "vdc", "y"); err == nil || errors.As(err, &r) {
		t.Errorf("a lookup that fails lets it go: %v", err)
	}

	for name, bad := range map[string][3]string{"an unknown thing": {"pool", "a", "SELECT $1"}, "no kind": {"vdc", "", "SELECT $1"}, "twice": {"vdc", "big", "SELECT $1"}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s was taken", name)
				}
			}()
			Holds(bad[0], bad[1], bad[2])
		}()
	}
}

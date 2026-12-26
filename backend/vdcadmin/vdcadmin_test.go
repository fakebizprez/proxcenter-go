package vdcadmin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
)

const lost = "lost" // the change is made, but the answer never comes

// stand is a cluster and a Backup Server in one. It writes the changes down in
// order.
type stand struct {
	mu      sync.Mutex
	answers map[string]any // data, an error text, or lost
	calls   []string
	bodies  map[string]string
}

type refusal string

func (s *stand) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	call := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api2/json")
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method != "GET" {
		s.calls = append(s.calls, call)
		s.bodies[call] = string(body)
	}
	answer := s.answers[call]
	if f, ok := answer.(func() any); ok {
		answer = f()
	}
	if answer == lost {
		panic(http.ErrAbortHandler)
	}
	if text, ok := answer.(refusal); ok {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, string(text))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": answer})
}

func (s *stand) answer(call string, data any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answers[call] = data
}

func (s *stand) took() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.calls
	s.calls = nil
	return out
}

func stage(t *testing.T) (*api.Kit, *stand) {
	t.Helper()
	readyWithin, readyEvery, storageWaits = 50*time.Millisecond, time.Millisecond, []time.Duration{time.Millisecond, time.Millisecond}
	k := apitest.New(t)
	s := &stand{bodies: map[string]string{}, answers: map[string]any{
		"GET /pools/p1":                            map[string]any{"members": []any{}},
		"GET /cluster/resources":                   []any{},
		"GET /cluster/sdn/zones":                   []any{},
		"GET /cluster/status":                      []any{map[string]any{"type": "node", "name": "n1", "ip": "10.0.0.1"}},
		"GET /storage/pbs-acme-a":                  refusal("storage 'pbs-acme-a' does not exist"),
		"POST /access/users/root@pam/token/vdc-v1": map[string]any{"tokenid": "root@pam!vdc-v1", "value": "s3cret"},
	}}
	front := httptest.NewServer(s)
	t.Cleanup(front.Close)
	for id, kind := range map[string]string{"c1": "pve", "b1": "pbs"} {
		sealed, err := k.Keys.Encrypt(map[string]string{"pve": "root@pam!t=x", "pbs": "root@pam!t:x"}[kind])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", fingerprint, "updatedAt") VALUES ($1, $1, $2, $3, $4, 'AA', now()) RETURNING id, type)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c WHERE type = 'pve'`, id, kind, front.URL, sealed); err != nil {
			t.Fatal(err)
		}
	}
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('globex', 'globex', 'Globex', 'iaas', now(), now())`)
	return k, s
}

const theVDC = `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v1', 'acme', 'c1', 'A', 'a', 'p1', 'za')`

func count(t *testing.T, k *api.Kit, table string) (n int) {
	t.Helper()
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func status(err error) int {
	var r *api.Refusal
	if errors.As(err, &r) {
		return r.Status
	}
	return 0
}

func expect(t *testing.T, what string, s *stand, want ...string) {
	t.Helper()
	if got := s.took(); !slices.Equal(got, want) {
		t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}

// A deletion goes from the inside out, stops at the first step that fails or
// whose outcome nobody knows, keeps the row then, and can be repeated.
func TestDelete(t *testing.T) {
	k, s := stage(t)
	apitest.Exec(t, k, theVDC,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type) VALUES ('n1', 'v1', 'net1', 'web', 10, 'vxlan')`,
		`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace, mode, pbs_token_id) VALUES ('x', 'v1', 'b1', 'main', 'a', 'auto', 'root@pam!vdc-v1')`,
		`INSERT INTO vdc_pbs_pve_storages (id, vdc_pbs_namespace_id, pve_connection_id, pve_storage_name) VALUES ('y', 'x', 'c1', 'pbs-acme-a')`)
	const (
		storage = "DELETE /storage/pbs-acme-a"
		token   = "DELETE /access/users/root@pam/token/vdc-v1"
		network = "DELETE /cluster/sdn/vnets/net1"
		zone    = "DELETE /cluster/sdn/zones/za"
		pool    = "DELETE /pools/p1"
		apply   = "PUT /cluster/sdn"
	)
	try := func() error { return remove(apitest.Call(t, k, "", "id", "v1")) }
	for _, failure := range []any{refusal("got no lock"), lost} {
		s.answer("GET /pools/p1", failure)
		if err := try(); err == nil {
			t.Error("deleted without a look at the pool")
		}
		expect(t, "no pool", s)
		s.answer("GET /pools/p1", map[string]any{"poolid": "p1"})
		if err := try(); err == nil {
			t.Error("deleted although the members of the pool are not told")
		}
		expect(t, "no members", s)
		s.answer("GET /pools/p1", map[string]any{"members": []any{}})

		s.answer(storage, failure)
		if err := try(); status(err) != http.StatusBadGateway {
			t.Errorf("the storage stays: %v", err)
		}
		expect(t, "the storage stays", s, storage)
		s.answer(storage, refusal("storage 'pbs-acme-a' does not exist"))
		if count(t, k, "vdc_pbs_pve_storages") != 1 {
			t.Fatal("a storage was forgotten")
		}
	}
	s.answer(network, refusal("locked"))
	if err := try(); status(err) != http.StatusBadGateway {
		t.Errorf("the network stays: %v", err)
	}
	expect(t, "the network stays", s, storage, token, network, apply)
	s.answer(network, nil)
	s.answer(zone, refusal("locked"))
	if err := try(); status(err) != http.StatusBadGateway {
		t.Errorf("the zone stays: %v", err)
	}
	expect(t, "the zone stays", s, network, zone, apply)
	s.answer(zone, nil)
	s.answer(pool, lost)
	if err := try(); status(err) != http.StatusBadGateway {
		t.Errorf("the pool stays: %v", err)
	}
	expect(t, "the pool stays", s, network, zone, pool, apply)
	if count(t, k, "vdcs") != 1 || count(t, k, "vdc_vnets") != 1 {
		t.Fatal("the vDC was forgotten")
	}
	for call, text := range map[string]string{network: "sdn vnet object 'net1' does not exist", zone: "sdn 'za' does not exist", pool: "pool 'p1' does not exist"} {
		s.answer(call, refusal(text))
	}
	if err := try(); err != nil {
		t.Errorf("the rest: %v", err)
	}
	expect(t, "the rest", s, network, zone, pool, apply)
	if n := count(t, k, "vdcs") + count(t, k, "vdc_vnets"); n != 0 {
		t.Errorf("%d rows are left", n)
	}
	var kept int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_logs WHERE action = 'delete' AND status = 'success'`).Scan(&kept); err != nil || kept != 1 {
		t.Errorf("%d audit rows, %v", kept, err)
	}
}

const newVDC = `{"tenantId": "acme", "connectionId": "c1", "name": "A", "slug": "a", "nodes": ["n1"], "primaryStorage": "ceph"}`

// What a failed creation made is taken back, and only that.
func TestCreateUndo(t *testing.T) {
	k, s := stage(t)
	try := func() error { return create(apitest.Call(t, k, newVDC)) }
	const pool, zone, dropZone, dropPool = "POST /pools", "POST /cluster/sdn/zones", "DELETE /cluster/sdn/zones/za", "DELETE /pools/vdc-acme-a"

	apitest.Exec(t, k, `ALTER TABLE vdc_usage_cache ADD CONSTRAINT none CHECK (vdc_id = '')`)
	if err := try(); err == nil {
		t.Error("a vDC without its rows was made")
	}
	expect(t, "the database refuses", s, pool, zone, dropZone, dropPool)
	s.answer(pool, refusal("pool 'vdc-acme-a' already exists"))
	if err := try(); err == nil {
		t.Error("a vDC without its rows was made")
	}
	expect(t, "the pool was there", s, pool, zone, dropZone)
	s.answer(pool, nil)
	s.answer(zone, refusal("sdn zone object ID 'za' already exists"))
	if err := try(); err == nil {
		t.Error("a vDC without its rows was made")
	}
	expect(t, "the zone was there", s, pool, zone, dropPool)
	apitest.Exec(t, k, `ALTER TABLE vdc_usage_cache DROP CONSTRAINT none`)
	s.answer(zone, lost)
	if err := try(); err == nil {
		t.Error("a vDC without a zone was made")
	}
	expect(t, "the zone got lost", s, pool, zone, dropPool)
	s.answer(pool, lost)
	if err := try(); err == nil {
		t.Error("a vDC without a pool was made")
	}
	expect(t, "the pool got lost", s, pool)
	if n := count(t, k, "vdcs"); n != 0 {
		t.Errorf("%d vDCs", n)
	}
}

func TestCreateAtOnce(t *testing.T) {
	k, s := stage(t)
	errs := make([]error, 4)
	var work sync.WaitGroup
	for i := range errs {
		work.Go(func() { errs[i] = create(apitest.Call(t, k, newVDC)) })
	}
	work.Wait()
	made := 0
	for _, err := range errs {
		if err == nil {
			made++
		} else if status(err) != http.StatusConflict {
			t.Error(err)
		}
	}
	if made != 1 || count(t, k, "vdcs") != 1 {
		t.Errorf("%d were made", made)
	}
	expect(t, "all", s, "POST /pools", "POST /cluster/sdn/zones", "PUT /cluster/sdn")
}

// A binding that fails on the Backup Server leaves no token and no row. One
// whose storage fails can be tried again.
func TestBind(t *testing.T) {
	k, s := stage(t)
	apitest.Exec(t, k, theVDC, `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v2', 'globex', 'c1', 'G', 'g', 'p2')`)
	try := func(body string) (string, error) {
		c := apitest.Call(t, k, body, "id", "v1")
		err := bind(c)
		return c.W.(*httptest.ResponseRecorder).Body.String(), err
	}
	const (
		body      = `{"pbsConnectionId": "b1", "datastore": "main"}`
		namespace = "POST /admin/datastore/main/namespace"
		token     = "POST /access/users/root@pam/token/vdc-v1"
		drop      = "DELETE /access/users/root@pam/token/vdc-v1"
		acl       = "PUT /access/acl"
		storage   = "POST /storage"
		get       = "GET /storage/pbs-acme-a"
	)
	s.answer("GET /admin/datastore/main/status", refusal("no"))
	if _, err := try(body); err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Errorf("a token that never works: %v", err)
	}
	expect(t, "a token that never works", s, namespace, namespace, token, acl, acl, drop)
	s.answer("GET /admin/datastore/main/status", nil)
	minted := s.answers[token]
	s.answer(token, lost)
	if _, err := try(body); err == nil {
		t.Error("bound without a token")
	}
	expect(t, "a token that got lost", s, namespace, namespace, token, drop)
	s.answer(token, minted)
	if n := count(t, k, "vdc_pbs_namespaces"); n != 0 {
		t.Fatalf("%d bindings", n)
	}

	s.answer(storage, refusal("invalid"))
	answer, err := try(body)
	if err != nil || !strings.Contains(answer, `"failed"`) {
		t.Errorf("no storage: %v %s", err, answer)
	}
	if strings.Contains(answer, "s3cret") {
		t.Error("the answer has the secret")
	}
	s.took()
	var id string
	if err := k.DB.QueryRow(t.Context(), `SELECT id FROM vdc_pbs_namespaces`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	retry := func() error { return retryStorage(apitest.Call(t, k, "", "id", "v1", "bindingId", id)) }
	there := map[string]any{"type": "pbs", "server": "127.0.0.1", "datastore": "main", "namespace": "tenant-acme/vdc-a", "username": "root@pam!vdc-v1"}

	// The answer to the storage gets lost, but it is there.
	looks := 0
	s.answer(storage, lost)
	s.answer(get, func() any {
		if looks++; looks == 1 {
			return refusal("storage 'pbs-acme-a' does not exist")
		}
		return there
	})
	if err := retry(); err != nil {
		t.Errorf("a storage whose answer got lost: %v", err)
	}
	expect(t, "a storage whose answer got lost", s, storage)

	apitest.Exec(t, k, `DELETE FROM vdc_pbs_pve_storages`)
	s.answer(get, map[string]any{"type": "pbs", "server": "127.0.0.1", "datastore": "main", "namespace": "other", "username": "root@pam!vdc-v1"})
	if err := retry(); status(err) != http.StatusConflict {
		t.Errorf("a storage of somebody else: %v", err)
	}
	expect(t, "a storage of somebody else", s)
	s.answer(get, there)
	if err := retry(); err != nil {
		t.Error(err)
	}
	expect(t, "the storage is there", s, "PUT /storage/pbs-acme-a")
	if !strings.Contains(s.bodies["PUT /storage/pbs-acme-a"], "s3cret") {
		t.Error("the storage did not get the secret")
	}

	// A second binding shares the token, and gives only its own rights back.
	if _, err := try(`{"pbsConnectionId": "b1", "datastore": "main", "namespace": "more"}`); err != nil {
		t.Error(err)
	}
	expect(t, "a second binding", s, namespace, acl, acl)
	var second string
	if err := k.DB.QueryRow(t.Context(), `SELECT id FROM vdc_pbs_namespaces WHERE namespace = 'more'`).Scan(&second); err != nil {
		t.Fatal(err)
	}
	if err := unbind(apitest.Call(t, k, "", "id", "v2", "bindingId", second)); status(err) != http.StatusNotFound {
		t.Errorf("unbound through another vDC: %v", err)
	}
	if err := unbind(apitest.Call(t, k, "", "id", "v1", "bindingId", second)); err != nil {
		t.Error(err)
	}
	expect(t, "the second goes", s, acl)
	if got := s.bodies[acl]; !strings.Contains(got, `/datastore/main/more"`) || !strings.Contains(got, `"delete":true`) {
		t.Errorf("rights: %s", got)
	}

	// The name spaces of two tenants must not lie in one another.
	for _, name := range []string{"tenant-acme", "tenant-acme/vdc-a/deep"} {
		c := apitest.Call(t, k, `{"pbsConnectionId": "b1", "datastore": "main", "namespace": "`+name+`"}`, "id", "v2")
		if err := bind(c); status(err) != http.StatusConflict {
			t.Errorf("%s: %v", name, err)
		}
	}
	expect(t, "nested", s)

	s.answer(drop, refusal("no"))
	c := apitest.Call(t, k, "", "id", "v1", "bindingId", id)
	if err := unbind(c); err != nil || !strings.Contains(c.W.(*httptest.ResponseRecorder).Body.String(), "could not be revoked") {
		t.Errorf("a token that stays: %v", err)
	}
	expect(t, "the last goes", s, "DELETE /storage/pbs-acme-a", drop)
}

// While a vDC is being bound it can be deleted. Then nothing of the binding may
// stay.
func TestBindGone(t *testing.T) {
	k, s := stage(t)
	apitest.Exec(t, k, theVDC)
	s.answer("GET /admin/datastore/main/status", func() any {
		_, _ = k.DB.Exec(t.Context(), `DELETE FROM vdcs`)
		return nil
	})
	if err := bind(apitest.Call(t, k, `{"pbsConnectionId": "b1", "datastore": "main"}`, "id", "v1")); status(err) != http.StatusConflict {
		t.Error(err)
	}
	if got := s.took(); got[len(got)-1] != "DELETE /access/users/root@pam/token/vdc-v1" {
		t.Errorf("%q", got)
	}
}

func TestNames(t *testing.T) {
	for _, name := range []string{"", "/", "a/", "/a", "a//b", "..", "a/../b", "a b", "a/b/c/d/e/f/g/h", strings.Repeat("x", 257)} {
		if checkNames("main", name) == nil {
			t.Errorf("namespace %q", name)
		}
	}
	for _, name := range []string{"", ".", "a/b", "a b"} {
		if checkNames(name, "a") == nil {
			t.Errorf("datastore %q", name)
		}
	}
	if err := checkNames("main", "tenant-a/vdc-b/c_1.x"); err != nil {
		t.Error(err)
	}
	for address, want := range map[string]string{"https://pbs.example.test:8007/": "pbs.example.test", "https://pbs.example.test": "pbs.example.test", "10.0.0.1:8007/x": "10.0.0.1", "https://[fd00::1]:8007": "[fd00::1]", "https://a:123456": "a:123456"} {
		if got := hostOf(address); got != want {
			t.Errorf("%s: %s", address, got)
		}
	}
	names := zoneNames("v1", "acme-lab-9")
	if names[0] != "zacmelab" || len(names[1]) != 8 || !strings.HasPrefix(names[1], "zacmel") {
		t.Errorf("%q", names)
	}
	long := place{tenantSlug: "Tenant-" + strings.Repeat("a", 40), slug: "b"}
	if name := long.storageName(); len(name) != 40 || !strings.HasPrefix(name, "pbs-tenanta") {
		t.Error(name)
	}
}

// A pool or a zone of somebody else must not become the vDC's: its guests would
// mix, and deleting the vDC would delete them.
func TestCreateTaken(t *testing.T) {
	k, s := stage(t)
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme-lab', 'acme-lab', 'Lab', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v2', 'acme-lab', 'c1', 'Theirs', 'x', 'vdc-acme-lab-x')`,
		`INSERT INTO sdn_vlan_zones (id, connection_id, bridge, zone_name) VALUES ('l', 'c1', 'vmbr0', 'vl0')`,
		`INSERT INTO sdn_evpn_zones (id, name, zone_name, vrf_vxlan, vni_start, vni_end) VALUES ('e', 'Shared', 'evz', 7000, 7001, 7009)`)
	for change, want := range map[string]int{`"slug": "lab-x"`: http.StatusConflict, `"sdnZoneName": "vl0"`: http.StatusInternalServerError, `"sdnZoneName": "evz"`: http.StatusInternalServerError} {
		if err := create(apitest.Call(t, k, strings.TrimSuffix(newVDC, "}")+", "+change+"}")); status(err) != want {
			t.Errorf("%s: %v", change, err)
		}
	}
	expect(t, "taken", s)
}

// A zone that is synced while its vDC is deleted must not come back.
func TestSyncGone(t *testing.T) {
	k, s := stage(t)
	apitest.Exec(t, k, theVDC)
	deleting, done := make(chan bool), make(chan error, 1)
	s.answer("GET /cluster/sdn/zones/za", refusal("sdn 'za' does not exist"))
	err := vdcnet.Alone(t.Context(), k, func() error {
		go func() { close(deleting); done <- syncZone(apitest.Call(t, k, "", "id", "v1")) }()
		<-deleting
		time.Sleep(50 * time.Millisecond)
		_, err := k.DB.Exec(t.Context(), `DELETE FROM vdcs`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; status(err) != http.StatusNotFound {
		t.Errorf("synced: %v", err)
	}
	expect(t, "sync", s)
}

// A feature that keeps a vDC or one of its networks, as the tests of this package play it.
func init() {
	for _, of := range []string{"vdc", "network"} {
		vdc.Holds(of, "testThings", `SELECT value #>> '{}' FROM settings WHERE key = 'test.holds.' || $1`)
	}
}

// While something still needs a vDC, nothing of it changes, also not in Proxmox. What
// comes while the deletion is at work keeps it too.
func TestDeleteInUse(t *testing.T) {
	k, s := stage(t)
	const hold = `INSERT INTO settings (key, tenant_id, value) VALUES ('test.holds.v1', 'default', '"203.0.113.10"')`
	apitest.Exec(t, k, theVDC, hold)
	// A guest that is gone would be taken out of the pool.
	s.answer("GET /pools/p1", map[string]any{"members": []any{map[string]any{"type": "qemu", "vmid": 100}}})
	try := func() error { return remove(apitest.Call(t, k, "", "id", "v1")) }
	inUse := func(what string, err error) {
		t.Helper()
		var r *api.Refusal
		if !errors.As(err, &r) || r.Status != http.StatusConflict {
			t.Fatalf("%s: %v", what, err)
		}
		if raw, _ := json.Marshal(r.Body); !strings.Contains(string(raw), `"uses":{"testThings":["203.0.113.10"]}`) {
			t.Errorf("%s: %s", what, raw)
		}
		if count(t, k, "vdcs") != 1 {
			t.Fatalf("%s: the vDC was forgotten", what)
		}
	}
	inUse("in use", try())
	expect(t, "in use", s)

	apitest.Exec(t, k, `DELETE FROM settings`)
	s.answer("DELETE /pools/p1", func() any { apitest.Exec(t, k, hold); return nil })
	inUse("in use since the first look", try())
	expect(t, "in use since the first look", s, "PUT /pools/p1", "DELETE /cluster/sdn/zones/za", "DELETE /pools/p1", "PUT /cluster/sdn")

	// Something is being stored for the vDC while its last transaction begins.
	apitest.Exec(t, k, `DELETE FROM settings`)
	s.answer("DELETE /pools/p1", nil)
	inUse("in use at the last moment", apitest.Behind(t, k, []string{`SELECT FROM vdcs WHERE id = 'v1' FOR KEY SHARE`, hold}, try))
	expect(t, "in use at the last moment", s, "PUT /pools/p1", "DELETE /cluster/sdn/zones/za", "DELETE /pools/p1", "PUT /cluster/sdn")

	// The same for a feature that says only which network it needs.
	const holdNetwork = `INSERT INTO settings (key, tenant_id, value) VALUES ('test.holds.n1', 'default', '"203.0.113.10"')`
	apitest.Exec(t, k, `INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('n1', 'v1', 'net1', 'front', 1)`, `DELETE FROM settings`, holdNetwork)
	inUse("a network in use", try())
	expect(t, "a network in use", s)
	apitest.Exec(t, k, `DELETE FROM settings`)
	inUse("a network in use at the last moment", apitest.Behind(t, k, []string{`SELECT FROM vdc_vnets WHERE id = 'n1' FOR KEY SHARE`, holdNetwork}, try))

	apitest.Exec(t, k, `DELETE FROM settings`)
	if err := try(); err != nil || count(t, k, "vdcs") != 0 {
		t.Errorf("nothing needs it any more: %v", err)
	}
}

package templates

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestFindChecksum(t *testing.T) {
	sum, long := strings.Repeat("Ab", 32), strings.Repeat("cd", 64)
	for list, want := range map[string]string{
		sum + "  a.qcow2":                  "sha256 " + strings.ToLower(sum),
		sum + " *a.qcow2\r\n":              "sha256 " + strings.ToLower(sum),
		"# x\n" + long + "  ./dir/a.qcow2": "sha512 " + long,
		"SHA512 (a.qcow2) = " + long:       "sha512 " + long,
		"SHA256 (a.qcow2) = " + long:       " ",
		sum:                                "sha256 " + strings.ToLower(sum),
		sum + "\n" + long:                  " ",
		sum + "  b.qcow2":                  " ",
		sum + "  a.qcow2.old\n" + long + "  xa.qcow2": " ",
		strings.Repeat("a", 70) + "  a.qcow2":         " ",
		"":                                            " ",
		sum + "  b.qcow2\n" + long + "  a.qcow2\n" + "no": "sha512 " + long,
	} {
		if kind, got := findChecksum(list, "a.qcow2"); kind+" "+got != want {
			t.Errorf("%q: %s %s", list, kind, got)
		}
	}
}

func TestFetchChecksum(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SUMS":
			_, _ = io.WriteString(w, sum+"  a b.qcow2\n")
		case "/long":
			_, _ = w.Write(make([]byte, longestSums+1))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	k := apitest.New(t)
	for path, want := range map[string]string{
		"/SUMS": "", "/none": "HTTP 404 from " + s.URL + "/none", "/long": "the checksum manifest is too large",
	} {
		_, got, err := fetchChecksum(t.Context(), k, s.Client(), "https://x/y/a%20b.qcow2?z=1", s.URL+path)
		if want == "" && (err != nil || got != sum) || want != "" && (err == nil || err.Error() != want) {
			t.Errorf("%s: %s %v", path, got, err)
		}
	}
	if _, _, err := fetchChecksum(t.Context(), k, s.Client(), "https://x/other", s.URL+"/SUMS"); err == nil {
		t.Error("an image without a checksum is accepted")
	}
}

func TestThroughProxy(t *testing.T) {
	k := apitest.New(t)
	env := map[string]string{"https_proxy": "http://proxy:3128", "NO_PROXY": "lab.test, .example.test"}
	k.Getenv = func(name string) string { return env[name] }
	proxy := throughProxy(k)
	for host, want := range map[string]string{"vendor.test": "http://proxy:3128", "lab.test": "", "a.lab.test": "", "xlab.test": "http://proxy:3128", "example.test": "", "a.example.test": ""} {
		u, err := proxy(httptest.NewRequest("GET", "https://"+host+"/x", nil))
		got := ""
		if u != nil {
			got = u.String()
		}
		if err != nil || got != want {
			t.Errorf("%s: %s %v", host, got, err)
		}
	}
}

// cluster is one node with the virtual datacenter of tenant t, which may have
// two guests. drop leaves creations without an answer.
type cluster struct {
	kit  *api.Kit
	mu   sync.Mutex
	made int
	drop bool
	exit string // of the creation, which runs on without one
	pool string
}

func newCluster(t *testing.T, pool string) *cluster {
	s := &cluster{kit: apitest.New(t), pool: pool}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := map[string]string{
			"/pools/" + pool:                 `{"members":[{"type":"qemu","vmid":7,"node":"a","maxcpu":1}]}`,
			"/cluster/resources":             `[{"type":"node","node":"a","status":"online"}]`,
			"/nodes/a/storage/fast/content":  `[{"volid":"fast:import/x.qcow2","content":"import","size":1048576}]`,
			"/nodes/a/qemu/7/config":         `{}`,
			"/nodes/a/qemu/100/resize":       `null`,
			"/nodes/a/qemu/100/status/start": `null`,
		}[strings.TrimPrefix(r.URL.Path, "/api2/json")]
		switch {
		case strings.Contains(r.URL.Path, "/tasks/"):
			if answer = `{"status":"running"}`; s.exit != "" {
				answer = `{"status":"stopped","exitstatus":"` + s.exit + `"}`
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/qemu"):
			s.mu.Lock()
			s.made++
			drop := s.drop
			s.mu.Unlock()
			if drop {
				panic(http.ErrAbortHandler)
			}
			answer = `"UPID:a:00000001:00000001:00000001:qmcreate:1:root@pam:"`
		}
		if answer == "" {
			http.Error(w, "no", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{"data":`+answer+`}`)
	}))
	t.Cleanup(server.Close)
	token, err := s.kit.Keys.Encrypt("root@pam!t=x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.kit.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', $1, $2, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, server.URL, token); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, s.kit, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v', 't', 'c', 'v', 'v', '`+pool+`', 'z')`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n', 'v', 'a')`, `INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('s', 'v', 'fast')`,
		`INSERT INTO vdc_quotas (id, vdc_id, max_vms) VALUES ('q', 'v', 2)`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('vn', 'v', 'net', 'Net', 1)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s', 'vn', '10.0.0.0/28', '10.0.0.1')`,
		`INSERT INTO custom_images (id, tenant_id, slug, name, source_type, volume_id, source_connection_id, source_node, is_shared, updated_at) VALUES ('i', 'default', 'x', 'X', 'volume', 'fast:import/x.qcow2', 'c', 'a', true, now())`)
	return s
}

func (s *cluster) deploy(t *testing.T, vmid int) error {
	c := apitest.Call(t, s.kit, `{"connectionId":"c","node":"a","storage":"fast","vmid":`+strconv.Itoa(vmid)+`,"imageSlug":"x","hardware":{"networkBridge":"net"}}`)
	c.Caller.Tenant = "t"
	return deploy(c)
}

// Requests that arrive together must not pass a limit that has room for one.
func TestDeployTogether(t *testing.T) {
	s := newCluster(t, "p1")
	errs := make([]error, 8)
	var work sync.WaitGroup
	for i := range errs {
		work.Go(func() { errs[i] = s.deploy(t, 100+i) })
	}
	work.Wait()
	done := 0
	for _, err := range errs {
		if err == nil {
			done++
		}
	}
	if done != 1 {
		t.Errorf("%d guests are deployed: %v", done, errs)
	}
}

// The firmware and the TPM of a machine have disks too.
func TestDeployCountsSmallDisks(t *testing.T) {
	s := newCluster(t, "p5")
	apitest.Exec(t, s.kit, `UPDATE vdc_quotas SET max_storage_mb = 20484`)
	try := func(vmid int, more string) error {
		c := apitest.Call(t, s.kit, `{"connectionId":"c","node":"a","storage":"fast","vmid":`+strconv.Itoa(vmid)+`,"imageSlug":"x","hardware":{"networkBridge":"net","diskSize":"20G"`+more+`}}`)
		c.Caller.Tenant = "t"
		return deploy(c)
	}
	var full *api.Refusal
	if err := try(100, `,"bios":"ovmf","tpm":true`); !errors.As(err, &full) || full.Status != http.StatusConflict {
		t.Error("with both disks:", err)
	}
	if err := try(101, `,"bios":"ovmf"`); err != nil {
		t.Error("with one disk:", err)
	}
}

// Without an answer the guest may exist: it keeps its address and its place.
func TestDeployLostAnswer(t *testing.T) {
	s := newCluster(t, "p2")
	s.drop = true
	if err := s.deploy(t, 100); err != nil {
		t.Fatal(err)
	}
	var status string
	var addresses int
	for range 200 {
		if err := s.kit.DB.QueryRow(t.Context(), `SELECT status, (SELECT count(*) FROM vdc_ipam_allocations) FROM deployments`).Scan(&status, &addresses); err != nil {
			t.Fatal(err)
		}
		if status == "failed" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.mu.Lock()
	made := s.made
	s.mu.Unlock()
	if status != "failed" || addresses != 1 || made != 1 {
		t.Errorf("status %s, %d addresses, asked %d times", status, addresses, made)
	}
	if err := s.deploy(t, 101); err == nil {
		t.Error("the place of the guest is given away")
	}
}

// A guest that was made with warnings is there and keeps its address.
func TestDeployWarnings(t *testing.T) {
	for exit, want := range map[string]int{"WARNINGS: 1": 1, "unable to create VM 100": 0} {
		s := newCluster(t, "p4")
		s.exit = exit
		if err := s.deploy(t, 100); err != nil {
			t.Fatal(err)
		}
		var status string
		var addresses int
		for range 200 {
			if err := s.kit.DB.QueryRow(t.Context(), `SELECT status, (SELECT count(*) FROM vdc_ipam_allocations) FROM deployments`).Scan(&status, &addresses); err != nil {
				t.Fatal(err)
			}
			if status == "failed" {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if status != "failed" || addresses != want {
			t.Errorf("%s: status %s, %d addresses", exit, status, addresses)
		}
	}
}

func TestStorageNames(t *testing.T) {
	s := newCluster(t, "p3")
	c := apitest.Call(t, s.kit, `{"connectionId":"c","node":"a","storage":"fast:vm-1-disk-0,x=","vmid":100,"imageSlug":"x","hardware":{}}`)
	if err := deploy(c); err == nil || err.Error() != "Invalid storage" {
		t.Error(err)
	}
}
